//! Feature-gated adapter for Oracle's official synchronous Rust driver.
//!
//! The official driver's connection and cursor types never leave the dedicated
//! actor thread. This module passes only owned, backend-neutral requests and
//! serialized rows through [`super::oracledb_actor::BlockingConnectionActor`].

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::combinator::try_commit_section;
use asupersync::types::Time;
use serde_json::{Number, Value, json};

use crate::connection::{
    DbRequestQuota, ExecuteOutcome, OracleConnection, OracleRoutineArg, QueryRowStream,
    QueryRowStreamStart, WalletFileChoice, db_checkpoint, project_tsltz_rows,
};
use crate::error::QuarantineOutcome;
use crate::oracledb_actor::{
    ActorAdmission, BlockingConnectionActor, OfficialConnectGuard, OfficialConnectSlot,
};
use crate::serialize::canonical_nls_statements;
use crate::types::{
    OracleBackend, OracleBind, OracleCell, OracleConnectOptions, OracleConnectionInfo, OracleRow,
};
use crate::{DbError, SerializeOptions};

mod requests;
use requests::{
    OfficialCallBudget, OfficialCommand, OfficialLobLimits, OfficialReply, OfficialWireLimits,
};

const CLEANUP_MASKED_POLLS: u32 = 100;

// Keep the identity surface aligned with the driver-cx implementation without
// depending on `V$SESSION` visibility. `USERENV` is available to every
// authenticated Oracle session and this query remains actor-owned.
const OFFICIAL_SESSION_CONTEXT_SQL: &str = concat!(
    "SELECT SYS_CONTEXT('USERENV','CURRENT_SCHEMA') AS current_schema, ",
    "SYS_CONTEXT('USERENV','CURRENT_EDITION_NAME') AS current_edition, ",
    "SYS_CONTEXT('USERENV','SESSION_USER') AS session_user, ",
    "SYS_CONTEXT('USERENV','CURRENT_USER') AS current_user, ",
    "SYS_CONTEXT('USERENV','PROXY_USER') AS proxy_user, ",
    "SYS_CONTEXT('USERENV','MODULE') AS module, ",
    "SYS_CONTEXT('USERENV','ACTION') AS session_action, ",
    "SYS_CONTEXT('USERENV','CLIENT_IDENTIFIER') AS client_identifier, ",
    "SYS_CONTEXT('USERENV','CLIENT_INFO') AS client_info, ",
    "SYS_CONTEXT('USERENV','OS_USER') AS os_user, ",
    "SYS_CONTEXT('USERENV','HOST') AS host, ",
    "SYS_CONTEXT('USERENV','TERMINAL') AS terminal ",
    "FROM SYS.DUAL",
);

const OFFICIAL_SESSION_TIMEZONE_SQL: &str = "SELECT SESSIONTIMEZONE FROM SYS.DUAL";

/// An [`OracleConnection`] backed by Oracle's official synchronous driver.
///
/// Every physical driver connection is confined to a dedicated actor thread.
/// This adapter is compiled only with the `oracledb` feature and is selected
/// only for capability-compatible connection acquisition.
pub struct OfficialOracleConnection {
    options: OracleConnectOptions,
    actor: Arc<BlockingConnectionActor<OfficialCommand, OfficialReply>>,
    wire_limits: Arc<Mutex<OfficialWireLimits>>,
    closed: AtomicBool,
    policy_observation_pool: crate::pool::PolicyObservationSource,
}

/// Classifies an official-driver establishment failure by whether a physical
/// session could already have been used for setup work.
///
/// The registry may try driver-cx after [`Self::RawAcquisition`] only. Once
/// `oracledb::connect` has returned, even a failed timeout/NLS/session setup
/// can have an observable effect on that session, so a fresh backend would be
/// a forbidden second session rather than an acquisition retry.
#[derive(Debug)]
pub(crate) enum ConnectFailure {
    RawAcquisition(DbError),
    PostConnectSetup(DbError),
}

impl ConnectFailure {
    pub(crate) fn into_error(self) -> DbError {
        match self {
            Self::RawAcquisition(error) | Self::PostConnectSetup(error) => error,
        }
    }
}

impl OfficialOracleConnection {
    /// Opens a feature-gated official-driver connection through the actor.
    ///
    /// The adapter accepts only basic credentials and the driver's documented
    /// PEM-wallet configuration. IAM, external authentication, proxy auth,
    /// and unsupported TLS overrides are refused here so a later selector can
    /// route them directly to driver-cx; none is silently dropped.
    pub async fn connect(cx: &Cx, options: OracleConnectOptions) -> Result<Self, DbError> {
        Self::connect_for_backend_registry(cx, options, None)
            .await
            .map_err(ConnectFailure::into_error)
    }

    /// Opens an official connection while retaining the phase needed by the
    /// backend registry's acquisition-only fallback policy.
    ///
    /// Actor-boundary failures are intentionally conservative: the caller
    /// cannot determine whether the synchronous actor had advanced beyond the
    /// raw native connect, so they are treated as post-connect and never cause
    /// a new driver-cx session.
    pub(crate) async fn connect_for_backend_registry(
        cx: &Cx,
        options: OracleConnectOptions,
        logon_custody: Option<crate::pool::ObservationLogonCustody>,
    ) -> Result<Self, ConnectFailure> {
        db_checkpoint(cx, "official Oracle connect before actor startup")
            .map_err(ConnectFailure::RawAcquisition)?;
        crate::connection::validate_official_connect_options(&options)
            .map_err(ConnectFailure::RawAcquisition)?;

        let connect_slot = OfficialConnectGuard::shared()
            .acquire(cx)
            .await
            .map_err(ConnectFailure::RawAcquisition)?;
        let logon_owner = logon_custody
            .as_ref()
            .map(crate::pool::ObservationLogonCustody::hold);
        let actor = Arc::new(
            BlockingConnectionActor::spawn(
                move || OfficialActorResource::with_connect_slot(connect_slot, logon_owner),
                execute_actor_command,
            )
            .map_err(ConnectFailure::RawAcquisition)?,
        );
        let adapter = Self {
            wire_limits: Arc::new(Mutex::new(OfficialWireLimits {
                call_timeout: options.call_timeout,
                request_deadline: None,
                request_quota: None,
            })),
            options,
            actor,
            closed: AtomicBool::new(false),
            policy_observation_pool: crate::pool::PolicyObservationSource::default(),
        };
        let budget = match adapter.effective_budget(cx, "official Oracle connect") {
            Ok(budget) => budget,
            Err(error) => {
                Self::discard_failed_connect(&adapter.actor);
                return Err(ConnectFailure::RawAcquisition(error));
            }
        };
        let reply = match adapter
            .actor
            .call_with_deadline(
                cx,
                budget.deadline,
                OfficialCommand::Connect {
                    options: Box::new(adapter.options.clone()),
                    timeout: budget.timeout,
                },
            )
            .await
        {
            Ok(reply) => reply,
            Err(error) => {
                Self::discard_failed_connect(&adapter.actor);
                return Err(ConnectFailure::PostConnectSetup(error));
            }
        };
        if let Err(error) = expect_connect_reply(reply) {
            Self::discard_failed_connect(&adapter.actor);
            return Err(error);
        }
        if let Err(error) = db_checkpoint(cx, "official Oracle connect after actor startup") {
            Self::discard_failed_connect(&adapter.actor);
            return Err(ConnectFailure::PostConnectSetup(error));
        }
        Ok(adapter)
    }

    /// A failed establishment never leaves its just-created owner actor
    /// available for another command. This covers synchronous driver
    /// connection/setup errors, deadline/cancellation reports, and an
    /// unexpected connect reply.
    fn discard_failed_connect(actor: &BlockingConnectionActor<OfficialCommand, OfficialReply>) {
        actor.discard_nonblocking("official Oracle connection establishment failed");
    }

    async fn call(
        &self,
        cx: &Cx,
        command: OfficialCommand,
        phase: &'static str,
    ) -> Result<OfficialReply, DbError> {
        self.require_open()?;
        db_checkpoint(cx, phase)?;
        let budget = self.effective_budget(cx, phase)?;
        self.actor
            .call_with_deadline(cx, budget.deadline, command.with_timeout(budget.timeout))
            .await
    }

    async fn call_terminal(
        &self,
        cx: &Cx,
        command: OfficialCommand,
        phase: &'static str,
    ) -> Result<OfficialReply, DbError> {
        self.require_open()?;
        db_checkpoint(cx, phase)?;
        let budget = self.effective_budget(cx, phase)?;
        self.actor
            .call_terminal_with_deadline(cx, budget.deadline, command.with_timeout(budget.timeout))
            .await
    }

    fn effective_budget(
        &self,
        cx: &Cx,
        phase: &'static str,
    ) -> Result<OfficialCallBudget, DbError> {
        let limits = self
            .wire_limits
            .lock()
            .map_err(|_| DbError::Internal("official Oracle wire-limits lock poisoned".to_owned()))?
            .clone();
        limits.effective_budget(cx, phase)
    }

    fn require_open(&self) -> Result<(), DbError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(DbError::Quarantined {
                outcome: QuarantineOutcome::UnknownDiscarded,
                message: "official Oracle connection has already been closed and discarded"
                    .to_owned(),
            });
        }
        Ok(())
    }

    fn cleanup_timeout(&self) -> Option<Duration> {
        // Teardown must still retire the actor if a prior caller poisoned the
        // configuration lock. Falling back to the driver's default timeout is
        // safer than preserving a live session because cleanup configuration
        // could not be read.
        self.wire_limits
            .lock()
            .map(|limits| limits.call_timeout)
            .unwrap_or(None)
    }
}

#[derive(Default)]
struct OfficialActorResource {
    connection: Option<oracledb::Connection>,
    stream: Option<OfficialCursor>,
    /// Held only while the synchronous initial connection may still be
    /// uninterruptibly blocked. A successful setup releases it before this
    /// healthy session is returned; every failed/cancelled setup retains it
    /// until the actor and its native thread actually retire.
    connect_slot: Option<OfficialConnectSlot>,
    // Dropped after the connection and cursor fields, so an abandoned logon
    // cannot release pool custody while this native actor still owns its wire.
    _logon_owner: Option<crate::pool::ObservationLogonOwner>,
}

impl OfficialActorResource {
    fn with_connect_slot(
        connect_slot: OfficialConnectSlot,
        logon_owner: Option<crate::pool::ObservationLogonOwner>,
    ) -> Self {
        Self {
            connection: None,
            stream: None,
            connect_slot: Some(connect_slot),
            _logon_owner: logon_owner,
        }
    }

    fn release_connect_slot(&mut self) {
        let _ = self.connect_slot.take();
    }
}

struct OfficialCursor {
    cursor: oracledb::Cursor,
    metadata: Vec<oracledb::Metadata>,
}

#[derive(Clone)]
struct OfficialBinds(Vec<OfficialBind>);

#[derive(Clone)]
enum OfficialBind {
    Null(Option<String>),
    String(String),
    I64(i64),
    F64(f64),
    Bool(bool),
}

impl OfficialBinds {
    fn from_oracle_binds(binds: &[OracleBind]) -> Result<Self, DbError> {
        binds
            .iter()
            .map(OfficialBind::from_oracle_bind)
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    fn params(&self) -> Vec<&dyn oracledb::ToDbValue> {
        self.0.iter().map(OfficialBind::as_driver_value).collect()
    }
}

impl OfficialBind {
    fn from_oracle_bind(bind: &OracleBind) -> Result<Self, DbError> {
        match bind {
            OracleBind::Null => Ok(Self::Null(None)),
            OracleBind::String(value) => Ok(Self::String(value.clone())),
            OracleBind::I64(value) => Ok(Self::I64(*value)),
            OracleBind::F64(value) => Ok(Self::F64(*value)),
            OracleBind::Bool(value) => Ok(Self::Bool(*value)),
            OracleBind::TimestampTz { .. } => Err(DbError::UnsupportedFeature(
                "official Oracle backend cannot bind TIMESTAMP WITH TIME ZONE without losing its UTC offset"
                    .to_owned(),
            )),
        }
    }

    fn as_driver_value(&self) -> &dyn oracledb::ToDbValue {
        match self {
            Self::Null(value) => value,
            Self::String(value) => value,
            Self::I64(value) => value,
            Self::F64(value) => value,
            Self::Bool(value) => value,
        }
    }
}

/// One routine argument for the official driver: an input value, or an OUT
/// slot of a scalar type this adapter decodes exactly (NUMBER as its exact
/// decimal text, VARCHAR2). Other OUT kinds are refused before the call.
#[derive(Clone)]
enum OfficialRoutineBind {
    In(OfficialBind),
    Out(OfficialOutKind),
}

#[derive(Clone, Copy)]
enum OfficialOutKind {
    Number,
    Varchar2,
}

impl OfficialOutKind {
    const NUMBER: &'static oracledb::DbType = oracledb::DB_TYPE_NUMBER;
    const VARCHAR: &'static oracledb::DbType = oracledb::DB_TYPE_VARCHAR;

    fn db_type(&self) -> &&'static oracledb::DbType {
        match self {
            Self::Number => &Self::NUMBER,
            Self::Varchar2 => &Self::VARCHAR,
        }
    }
}

impl OfficialRoutineBind {
    fn from_routine_arg(arg: &OracleRoutineArg) -> Result<Self, DbError> {
        match arg.view() {
            crate::connection::RoutineArgView::Input(value) => {
                OfficialBind::from_oracle_bind(value).map(Self::In)
            }
            // ORA type 2 is NUMBER; type 1 with the implicit character set
            // form (csfrm 1) is VARCHAR2.
            crate::connection::RoutineArgView::Output {
                ora_type_num: 2, ..
            } => Ok(Self::Out(OfficialOutKind::Number)),
            crate::connection::RoutineArgView::Output {
                ora_type_num: 1,
                csfrm: 1,
            } => Ok(Self::Out(OfficialOutKind::Varchar2)),
            crate::connection::RoutineArgView::Output { .. }
            | crate::connection::RoutineArgView::ObjectOutput => Err(DbError::UnsupportedFeature(
                "official Oracle backend routine calls support only NUMBER and VARCHAR2 OUT binds"
                    .to_owned(),
            )),
        }
    }
}

fn execute_actor_command(
    resource: &mut OfficialActorResource,
    command: OfficialCommand,
    admission: ActorAdmission,
) -> Result<OfficialReply, DbError> {
    match command.tighten_for_actor_admission(admission.remaining_timeout()) {
        OfficialCommand::Connect { options, timeout } => {
            if resource.connection.is_some() {
                return Err(DbError::Internal(
                    "official Oracle actor received a duplicate connect command".to_owned(),
                ));
            }
            let config = match config_from_options(&options) {
                Ok(config) => config,
                Err(error) => {
                    return Ok(OfficialReply::ConnectFailed(
                        ConnectFailure::RawAcquisition(error),
                    ));
                }
            };
            ensure_official_tls_provider();
            let connection = match oracledb::connect(config) {
                Ok(connection) => connection,
                Err(error) => {
                    return Ok(OfficialReply::ConnectFailed(
                        ConnectFailure::RawAcquisition(official_error(
                            error,
                            OfficialOperation::Connect,
                        )),
                    ));
                }
            };
            if let Err(error) = connection
                .set_call_timeout(timeout)
                .map_err(|error| official_error(error, OfficialOperation::Connect))
            {
                return Ok(OfficialReply::ConnectFailed(
                    ConnectFailure::PostConnectSetup(error),
                ));
            }
            for statement in canonical_nls_statements() {
                if let Err(error) = connection
                    .execute(statement, &[])
                    .map_err(|error| official_error(error, OfficialOperation::Connect))
                {
                    return Ok(OfficialReply::ConnectFailed(
                        ConnectFailure::PostConnectSetup(error),
                    ));
                }
            }
            for statement in &options.session_statements {
                if let Err(error) = connection
                    .execute(statement, &[])
                    .map_err(|error| official_error(error, OfficialOperation::Connect))
                {
                    return Ok(OfficialReply::ConnectFailed(
                        ConnectFailure::PostConnectSetup(error),
                    ));
                }
            }
            resource.connection = Some(connection);
            resource.release_connect_slot();
            Ok(OfficialReply::Unit)
        }
        OfficialCommand::Ping { timeout } => {
            let connection = ready_connection(resource)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Query)?;
            connection
                .ping()
                .map_err(|error| official_error(error, OfficialOperation::Query))?;
            Ok(OfficialReply::Unit)
        }
        OfficialCommand::Describe { timeout } => {
            let connection = ready_connection(resource)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Query)?;
            let session_context = official_session_context(connection)?;
            let info = OracleConnectionInfo {
                backend: Some(OracleBackend::OfficialOracle),
                server_version: Some(official_server_version(connection)?),
                service_name: Some(
                    connection
                        .service_name()
                        .map_err(|error| official_error(error, OfficialOperation::Query))?
                        .to_owned(),
                ),
                instance_name: Some(
                    connection
                        .instance_name()
                        .map_err(|error| official_error(error, OfficialOperation::Query))?
                        .to_owned(),
                ),
                sid: Some(
                    connection
                        .session_id()
                        .map_err(|error| official_error(error, OfficialOperation::Query))?
                        .to_string(),
                ),
                serial_number: Some(
                    connection
                        .serial_num()
                        .map_err(|error| official_error(error, OfficialOperation::Query))?
                        .to_string(),
                ),
                current_schema: session_context.current_schema,
                current_edition: session_context.current_edition,
                session_user: session_context.session_user,
                current_user: session_context.current_user,
                proxy_user: session_context.proxy_user,
                module: session_context.module,
                action: session_context.action,
                client_identifier: session_context.client_identifier,
                client_info: session_context.client_info,
                os_user: session_context.os_user,
                host: session_context.host,
                terminal: session_context.terminal,
                ..OracleConnectionInfo::default()
            };
            Ok(OfficialReply::ConnectionInfo(Box::new(info)))
        }
        OfficialCommand::Query {
            sql,
            binds,
            lob_limits,
            provenance,
            timeout,
        } => {
            let connection = ready_connection(resource)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Query)?;
            let params = binds.params();
            let statement = connection
                .statement(&sql)
                .map_err(|error| official_error(error, OfficialOperation::Query))?;
            let statement = match provenance {
                crate::ReadQueryProvenance::Catalog(_) => statement.exclude_from_cache(),
                _ => statement,
            };
            let mut cursor = statement
                .fetch_lobs()
                .build()
                .map_err(|error| official_error(error, OfficialOperation::Query))?
                .query(&params)
                .map_err(|error| official_error(error, OfficialOperation::Query))?;
            let metadata = cursor.columns().to_vec();
            let mut rows = Vec::new();
            for next in &mut cursor {
                let mut row =
                    next.map_err(|error| official_error(error, OfficialOperation::Query))?;
                rows.push(row_from_official(&mut row, &metadata, lob_limits)?);
            }
            if rows.iter().any(|row| {
                row.columns.iter().any(|(_, cell)| {
                    cell.oracle_type == "TIMESTAMP WITH LOCAL TIME ZONE" && cell.value.is_some()
                })
            }) {
                drop(cursor);
                let zone = connection
                    .query_row(OFFICIAL_SESSION_TIMEZONE_SQL, &[])
                    .map_err(|error| official_error(error, OfficialOperation::Query))?
                    .get::<String>(0)
                    .map_err(|error| official_error(error, OfficialOperation::Query))?;
                project_tsltz_rows(&mut rows, &zone)?;
            }
            Ok(OfficialReply::Rows(rows))
        }
        OfficialCommand::StartStream {
            sql,
            binds,
            timeout,
        } => {
            if resource.stream.is_some() {
                return Err(stream_not_recovered());
            }
            let connection = ready_connection(resource)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Query)?;
            let params = binds.params();
            let cursor = connection
                .statement(&sql)
                .map_err(|error| official_error(error, OfficialOperation::Query))?
                .fetch_lobs()
                .build()
                .map_err(|error| official_error(error, OfficialOperation::Query))?
                .query(&params)
                .map_err(|error| official_error(error, OfficialOperation::Query))?;
            let metadata = cursor.columns().to_vec();
            let columns = metadata
                .iter()
                .map(|column| column.name().to_owned())
                .collect();
            resource.stream = Some(OfficialCursor { cursor, metadata });
            Ok(OfficialReply::StreamStarted { columns })
        }
        OfficialCommand::NextStream { timeout } => {
            let stream = resource.stream.as_mut().ok_or_else(stream_not_started)?;
            let connection = resource.connection.as_ref().ok_or_else(closed_connection)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Query)?;
            let row = match stream.cursor.next() {
                Some(Ok(mut row)) => Some(row_from_official(
                    &mut row,
                    &stream.metadata,
                    OfficialLobLimits::from(&SerializeOptions::default()),
                )?),
                Some(Err(error)) => return Err(official_error(error, OfficialOperation::Query)),
                None => None,
            };
            Ok(OfficialReply::NextRow(row))
        }
        OfficialCommand::RecoverStream { timeout } => {
            let connection = resource.connection.as_ref().ok_or_else(closed_connection)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Query)?;
            let _ = resource.stream.take();
            Ok(OfficialReply::Unit)
        }
        OfficialCommand::Execute {
            sql,
            binds,
            timeout,
        } => {
            let connection = ready_connection(resource)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Execute)?;
            let params = binds.params();
            let result = connection
                .execute(&sql, &params)
                .map_err(|error| official_error(error, OfficialOperation::Execute))?;
            Ok(OfficialReply::RowsAffected(result.rows_affected()))
        }
        OfficialCommand::CallRoutine {
            sql,
            binds,
            timeout,
        } => {
            let connection = ready_connection(resource)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Execute)?;
            let params: Vec<&dyn oracledb::ToDbValue> = binds
                .iter()
                .map(|bind| match bind {
                    OfficialRoutineBind::In(value) => value.as_driver_value(),
                    OfficialRoutineBind::Out(kind) => kind.db_type() as &dyn oracledb::ToDbValue,
                })
                .collect();
            let mut result = connection
                .execute(&sql, &params)
                .map_err(|error| official_error(error, OfficialOperation::Execute))?;
            let out = result.out_bind_data();
            let mut cells = Vec::new();
            // The driver returns OUT values in bind order, inputs omitted.
            for (index, kind) in binds
                .iter()
                .filter_map(|bind| match bind {
                    OfficialRoutineBind::Out(kind) => Some(*kind),
                    OfficialRoutineBind::In(_) => None,
                })
                .enumerate()
            {
                cells.push(match kind {
                    OfficialOutKind::Number => number_cell(
                        out.get::<Option<oracledb::OracleNumber>>(index)
                            .map_err(|error| official_error(error, OfficialOperation::Execute))?,
                        "NUMBER",
                    ),
                    OfficialOutKind::Varchar2 => OracleCell::new(
                        "VARCHAR2",
                        out.get::<Option<String>>(index)
                            .map_err(|error| official_error(error, OfficialOperation::Execute))?,
                    ),
                });
            }
            Ok(OfficialReply::Routine(ExecuteOutcome::new(
                result.rows_affected(),
                cells,
            )))
        }
        OfficialCommand::Commit { timeout } => {
            let connection = ready_connection(resource)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Execute)?;
            connection
                .commit()
                .map_err(|error| official_error(error, OfficialOperation::Execute))?;
            Ok(OfficialReply::Unit)
        }
        OfficialCommand::Rollback { timeout } => {
            let connection = ready_connection(resource)?;
            set_driver_timeout(connection, timeout, OfficialOperation::Execute)?;
            connection
                .rollback()
                .map_err(|error| official_error(error, OfficialOperation::Execute))?;
            Ok(OfficialReply::Unit)
        }
        OfficialCommand::Close { timeout } => {
            let mut connection = resource.connection.take().ok_or_else(closed_connection)?;
            resource.stream.take();
            set_driver_timeout(&connection, timeout, OfficialOperation::Execute)?;
            connection
                .close()
                .map_err(|error| official_error(error, OfficialOperation::Execute))?;
            Ok(OfficialReply::Unit)
        }
    }
}

fn ready_connection(resource: &OfficialActorResource) -> Result<&oracledb::Connection, DbError> {
    if resource.stream.is_some() {
        return Err(stream_not_recovered());
    }
    resource.connection.as_ref().ok_or_else(closed_connection)
}

#[derive(Default)]
struct OfficialSessionContext {
    current_schema: Option<String>,
    current_edition: Option<String>,
    session_user: Option<String>,
    current_user: Option<String>,
    proxy_user: Option<String>,
    module: Option<String>,
    action: Option<String>,
    client_identifier: Option<String>,
    client_info: Option<String>,
    os_user: Option<String>,
    host: Option<String>,
    terminal: Option<String>,
}

const OFFICIAL_SERVER_VERSION_FULL_SQL: &str =
    "SELECT MAX(version_full) FROM SYS.PRODUCT_COMPONENT_VERSION WHERE product LIKE 'Oracle%'";

/// The full server version, as driver-cx reports it.
///
/// Oracle 18c encodes only its release base ("18.0.0.0.0") in the
/// `AUTH_VERSION_NO` session value, which the official driver decodes
/// faithfully (python-oracledb reports the same), while driver-cx reports the
/// server's version string ("18.4.0.0.0") and 21c and later encode the full
/// version. Report the catalog's `VERSION_FULL` (18c and later) so both
/// backends describe the same server; see [`server_version_or_decoded`] for
/// when the decoded value is kept.
fn official_server_version(connection: &oracledb::Connection) -> Result<String, DbError> {
    let decoded = connection
        .version()
        .map_err(|error| official_error(error, OfficialOperation::Query))?
        .to_string();
    let full = connection
        .query_row(OFFICIAL_SERVER_VERSION_FULL_SQL, &[])
        .map_err(|error| official_error(error, OfficialOperation::Query))
        .and_then(|row| {
            row.get::<Option<String>>(0)
                .map_err(|error| official_error(error, OfficialOperation::Query))
        });
    server_version_or_decoded(decoded, full)
}

/// Prefer the catalog's full version, but an informational query must not fail
/// describe: an account without access to the view (ORA-00942, ORA-01031), a
/// pre-18 server without the column (ORA-00904), an empty value or any other
/// server-side refusal keeps the decoded version. Only an error that leaves the
/// session state uncertain (cancellation, lost connection) propagates, so a
/// broken session is never described as healthy.
fn server_version_or_decoded(
    decoded: String,
    full: Result<Option<String>, DbError>,
) -> Result<String, DbError> {
    match full {
        Ok(full) => Ok(full.filter(|full| !full.is_empty()).unwrap_or(decoded)),
        Err(error) if error.is_uncertain_session_state() => Err(error),
        Err(_) => Ok(decoded),
    }
}

fn official_session_context(
    connection: &oracledb::Connection,
) -> Result<OfficialSessionContext, DbError> {
    let row = connection
        .query_row(OFFICIAL_SESSION_CONTEXT_SQL, &[])
        .map_err(|error| official_error(error, OfficialOperation::Query))?;
    let get = |index| {
        row.get::<Option<String>>(index)
            .map_err(|error| official_error(error, OfficialOperation::Query))
    };
    Ok(OfficialSessionContext {
        current_schema: get(0)?,
        current_edition: get(1)?,
        session_user: get(2)?,
        current_user: get(3)?,
        proxy_user: get(4)?,
        module: get(5)?,
        action: get(6)?,
        client_identifier: get(7)?,
        client_info: get(8)?,
        os_user: get(9)?,
        host: get(10)?,
        terminal: get(11)?,
    })
}

fn closed_connection() -> DbError {
    DbError::Quarantined {
        outcome: QuarantineOutcome::UnknownDiscarded,
        message: "official Oracle connection is closed and cannot be reused".to_owned(),
    }
}

fn stream_not_started() -> DbError {
    DbError::Quarantined {
        outcome: QuarantineOutcome::UnknownDiscarded,
        message: "official Oracle owned row stream is no longer available".to_owned(),
    }
}

fn stream_not_recovered() -> DbError {
    DbError::Quarantined {
        outcome: QuarantineOutcome::UnknownDiscarded,
        message: "official Oracle owned row stream was not recovered before another operation"
            .to_owned(),
    }
}

fn set_driver_timeout(
    connection: &oracledb::Connection,
    timeout: Option<Duration>,
    operation: OfficialOperation,
) -> Result<(), DbError> {
    connection
        .set_call_timeout(timeout)
        .map_err(|error| official_error(error, operation))
}

/// The official driver builds its TLS configuration from rustls's
/// process-level default provider. This dependency graph compiles rustls with
/// both the aws-lc-rs and ring providers, so rustls cannot choose one and
/// panics inside the driver on the first TCPS connect, which ends the actor
/// and quarantines the session. Install ring, the provider oraclemcp's own TLS
/// code already uses explicitly; a default installed earlier is kept.
fn ensure_official_tls_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

fn config_from_options(options: &OracleConnectOptions) -> Result<oracledb::Config, DbError> {
    crate::connection::validate_official_connect_options(options)?;
    reject_auto_login_wallet_at_consumption(options)?;
    let username = options.username.as_deref().ok_or_else(|| {
        DbError::UnsupportedAuth(
            "official Oracle backend requires a username for password authentication".to_owned(),
        )
    })?;
    let password = options.password.as_deref().ok_or_else(|| {
        DbError::UnsupportedAuth(
            "official Oracle backend requires a password for password authentication".to_owned(),
        )
    })?;

    let mut config = oracledb::Config::default();
    if let Some(wallet) = &options.wallet_location {
        let wallet = wallet.to_str().ok_or_else(|| {
            DbError::UnsupportedAuth(
                "official Oracle backend requires a UTF-8 PEM wallet path".to_owned(),
            )
        })?;
        config = config.set_config_dir(wallet).set_wallet_location(wallet);
    }
    config = config
        .set_connect_string(&options.connect_string)
        .map_err(|error| official_error(error, OfficialOperation::Connect))?
        .set_credentials(username, password)
        .set_driver_name("oraclemcp");
    if let Some(wallet_password) = options.wallet_password.as_deref() {
        config = config.set_wallet_password(wallet_password);
    }
    if let Some(cache_size) = options.statement_cache_size {
        config = config.set_stmtcachesize(cache_size as usize);
    }
    Ok(config)
}

/// Refuse an auto-login wallet at the last boundary before the official driver
/// receives its directory path.
///
/// The capability selector is intentionally side-effect free apart from its
/// initial file observation. A `cwallet.sso` can appear after that observation
/// while driver-cx acquisition is in progress, so a selector result is not
/// sufficient authority to hand a wallet path to the PEM-only official driver.
/// This re-check runs on the owner actor immediately before building the
/// official configuration and fails closed instead of silently treating the
/// changed directory as a PEM wallet.
fn reject_auto_login_wallet_at_consumption(options: &OracleConnectOptions) -> Result<(), DbError> {
    let Some(wallet) = &options.wallet_location else {
        return Ok(());
    };
    if wallet.join(WalletFileChoice::Sso.file_name()).is_file() {
        return Err(DbError::UnsupportedAuth(
            "official Oracle backend does not support cwallet.sso auto-login wallets".to_owned(),
        ));
    }
    Ok(())
}

fn row_from_official(
    row: &mut oracledb::Row,
    metadata: &[oracledb::Metadata],
    lob_limits: OfficialLobLimits,
) -> Result<OracleRow, DbError> {
    let mut columns = Vec::with_capacity(metadata.len());
    for (index, metadata) in metadata.iter().enumerate() {
        let name = metadata.name().to_owned();
        columns.push((name, cell_from_official(row, index, metadata, lob_limits)?));
    }
    Ok(OracleRow { columns })
}

fn cell_from_official(
    row: &mut oracledb::Row,
    index: usize,
    metadata: &oracledb::Metadata,
    lob_limits: OfficialLobLimits,
) -> Result<OracleCell, DbError> {
    let oracle_type = oracle_type_name(metadata);
    let db_type = metadata.db_type().name();
    let cell = match db_type {
        "DB_TYPE_NUMBER" => number_cell(
            row.get::<Option<oracledb::OracleNumber>>(index)
                .map_err(|error| official_error(error, OfficialOperation::Query))?,
            oracle_type,
        ),
        "DB_TYPE_BINARY_DOUBLE" => OracleCell::new(
            oracle_type,
            row.get::<Option<f64>>(index)
                .map_err(|error| official_error(error, OfficialOperation::Query))?
                .map(|value| value.to_string()),
        ),
        "DB_TYPE_BINARY_FLOAT" => OracleCell::new(
            oracle_type,
            row.get::<Option<f32>>(index)
                .map_err(|error| official_error(error, OfficialOperation::Query))?
                .map(|value| value.to_string()),
        ),
        "DB_TYPE_BOOLEAN" => OracleCell::new(
            oracle_type,
            row.get::<Option<bool>>(index)
                .map_err(|error| official_error(error, OfficialOperation::Query))?
                .map(|value| value.to_string()),
        ),
        "DB_TYPE_RAW" | "DB_TYPE_LONG_RAW" => match row
            .get::<Option<Vec<u8>>>(index)
            .map_err(|error| official_error(error, OfficialOperation::Query))?
        {
            Some(bytes) => OracleCell::binary(oracle_type, bytes),
            None => OracleCell::new(oracle_type, None),
        },
        "DB_TYPE_CHAR"
        | "DB_TYPE_NCHAR"
        | "DB_TYPE_VARCHAR"
        | "DB_TYPE_NVARCHAR"
        | "DB_TYPE_LONG"
        | "DB_TYPE_LONG_NVARCHAR"
        | "DB_TYPE_ROWID"
        | "DB_TYPE_UROWID" => OracleCell::new(
            oracle_type,
            row.get::<Option<String>>(index)
                .map_err(|error| official_error(error, OfficialOperation::Query))?,
        ),
        "DB_TYPE_DATE" | "DB_TYPE_TIMESTAMP" | "DB_TYPE_TIMESTAMP_LTZ" | "DB_TYPE_TIMESTAMP_TZ" => {
            OracleCell::new(
                oracle_type,
                row.get::<Option<oracledb::OracleTimestamp>>(index)
                    .map_err(|error| official_error(error, OfficialOperation::Query))?
                    .as_ref()
                    .map(|value| format_official_timestamp_for_type(value, db_type))
                    .transpose()?,
            )
        }
        "DB_TYPE_INTERVAL_YM" => OracleCell::new(
            "INTERVAL YEAR TO MONTH",
            row.get::<Option<oracledb::OracleIntervalYM>>(index)
                .map_err(|error| official_error(error, OfficialOperation::Query))?
                .map(|value| format!("{}-{}", value.years(), value.months())),
        ),
        "DB_TYPE_INTERVAL_DS" => OracleCell::new(
            "INTERVAL DAY TO SECOND",
            row.get::<Option<oracledb::OracleIntervalDS>>(index)
                .map_err(|error| official_error(error, OfficialOperation::Query))?
                .map(|value| {
                    let fields = [
                        value.days(),
                        i32::from(value.hours()),
                        i32::from(value.minutes()),
                        i32::from(value.seconds()),
                        value.nanoseconds(),
                    ];
                    let negative = fields.iter().any(|part| *part < 0);
                    let positive = fields.iter().any(|part| *part > 0);
                    if negative && positive {
                        return Err(DbError::Query(
                            "mixed-sign INTERVAL DAY TO SECOND value".to_owned(),
                        ));
                    }
                    Ok(format!(
                        "{}{} {:02}:{:02}:{:02}.{:09}",
                        if negative { "-" } else { "" },
                        value.days().unsigned_abs(),
                        value.hours().unsigned_abs(),
                        value.minutes().unsigned_abs(),
                        value.seconds().unsigned_abs(),
                        value.nanoseconds().unsigned_abs()
                    ))
                })
                .transpose()?,
        ),
        "DB_TYPE_CLOB" | "DB_TYPE_NCLOB" | "DB_TYPE_BLOB" => {
            match row
                .take::<Option<oracledb::Lob>>(index)
                .map_err(|error| official_error(error, OfficialOperation::Query))?
            {
                Some(lob) => official_lob_cell(lob, db_type, lob_limits)?,
                None => OracleCell::new(
                    match db_type {
                        "DB_TYPE_BLOB" => "BLOB",
                        "DB_TYPE_NCLOB" => "NCLOB",
                        _ => "CLOB",
                    },
                    None,
                ),
            }
        }
        "DB_TYPE_VECTOR" => vector_cell(
            row.get::<Option<oracledb::Vector>>(index)
                .map_err(|error| official_error(error, OfficialOperation::Query))?,
            oracle_type,
        ),
        unsupported => {
            return Err(DbError::UnsupportedFeature(format!(
                "official Oracle backend does not yet serialize {unsupported} columns"
            )));
        }
    };
    Ok(cell)
}

fn official_lob_cell(
    mut lob: oracledb::Lob,
    db_type: &str,
    limits: OfficialLobLimits,
) -> Result<OracleCell, DbError> {
    let source_length = lob
        .get_size()
        .map_err(|error| official_error(error, OfficialOperation::Query))?;
    let binary = db_type == "DB_TYPE_BLOB";
    let cap = if binary {
        limits.max_blob_bytes
    } else {
        limits.max_lob_chars.saturating_mul(4)
    };
    let mut bytes = Vec::new();
    lob.take(u64::try_from(cap.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .map_err(|error| DbError::Query(format!("official Oracle LOB read failed: {error}")))?;
    if binary {
        Ok(OracleCell::binary(
            "BLOB",
            bytes.into_iter().take(limits.max_blob_bytes).collect(),
        )
        .with_source_length(source_length))
    } else {
        let valid_bytes = match std::str::from_utf8(&bytes) {
            Ok(_) => bytes.len(),
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            Err(error) => {
                return Err(DbError::Query(format!(
                    "official Oracle CLOB decode failed: {error}"
                )));
            }
        };
        let text = std::str::from_utf8(&bytes[..valid_bytes]).map_err(|error| {
            DbError::Query(format!("official Oracle CLOB decode failed: {error}"))
        })?;
        let preview: String = text.chars().take(limits.max_lob_chars).collect();
        Ok(OracleCell::new(
            if db_type == "DB_TYPE_NCLOB" {
                "NCLOB"
            } else {
                "CLOB"
            },
            Some(preview),
        )
        .with_source_length(source_length))
    }
}

fn number_cell(value: Option<oracledb::OracleNumber>, oracle_type: &'static str) -> OracleCell {
    // Deliberately format OracleNumber directly. Never decode a NUMBER through
    // f64: its 53-bit mantissa cannot represent a 38-digit Oracle NUMBER.
    OracleCell::new(oracle_type, value.map(|number| number.to_string()))
}

/// Project an official-driver timestamp according to the database column
/// metadata rather than inferring a timezone from its zero-valued fields.
///
/// `OracleTimestamp` represents DATE, plain TIMESTAMP, LTZ, and TSTZ with the
/// same struct. DATE and plain TIMESTAMP have no timezone. LTZ is projected
/// through the session timezone elsewhere. Since beta.5, TSTZ contains only
/// UTC components: the original offset is unavailable and must not be invented.
fn format_official_timestamp_for_type(
    value: &oracledb::OracleTimestamp,
    db_type: &str,
) -> Result<String, DbError> {
    match db_type {
        "DB_TYPE_DATE" => Ok(format_official_date_components(value)),
        "DB_TYPE_TIMESTAMP" | "DB_TYPE_TIMESTAMP_LTZ" => {
            Ok(format_official_timestamp_components(value))
        }
        "DB_TYPE_TIMESTAMP_TZ" => {
            if !value.is_utc() {
                return Err(DbError::Query(
                    "official TIMESTAMP WITH TIME ZONE value is not UTC".to_owned(),
                ));
            }
            chrono::NaiveDate::from_ymd_opt(
                i32::from(value.year()),
                u32::from(value.month()),
                u32::from(value.day()),
            )
            .and_then(|date| {
                date.and_hms_nano_opt(
                    u32::from(value.hour()),
                    u32::from(value.minute()),
                    u32::from(value.second()),
                    value.nanoseconds(),
                )
            })
            .ok_or_else(|| DbError::Query("invalid TIMESTAMP WITH TIME ZONE value".to_owned()))?;
            Ok(format!("{}Z", format_official_timestamp_components(value)))
        }
        _ => unreachable!("only timestamp database types may use this formatter"),
    }
}

fn format_official_date_components(value: &oracledb::OracleTimestamp) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        value.year(),
        value.month(),
        value.day(),
        value.hour(),
        value.minute(),
        value.second(),
    )
}

fn format_official_timestamp_components(value: &oracledb::OracleTimestamp) -> String {
    let timestamp = format_official_date_components(value);
    if value.nanoseconds() == 0 {
        return timestamp;
    }
    format!("{timestamp}.{:09}", value.nanoseconds())
}

fn vector_cell(value: Option<oracledb::Vector>, oracle_type: &'static str) -> OracleCell {
    match value {
        Some(vector) => OracleCell::structured(oracle_type, structured_official_vector(&vector)),
        None => OracleCell::new(oracle_type, None),
    }
}

/// Project the official driver's VECTOR value onto the existing structured
/// `OracleCell` contract. This deliberately matches the driver-cx shape so
/// callers observe no backend-dependent representation change.
fn structured_official_vector(vector: &oracledb::Vector) -> Value {
    match vector {
        oracledb::Vector::Dense(values) => {
            let (format, values) = structured_official_vector_values(values);
            json!({
                "kind": "vector",
                "storage": "dense",
                "format": format,
                "values": values,
            })
        }
        oracledb::Vector::Sparse(sparse) => {
            let (format, values) = structured_official_vector_values(sparse.values());
            json!({
                "kind": "vector",
                "storage": "sparse",
                "format": format,
                "num_dimensions": sparse.num_dimensions(),
                "indices": sparse.indices(),
                "values": values,
            })
        }
    }
}

fn structured_official_vector_values(values: &oracledb::VectorData) -> (&'static str, Value) {
    match values {
        oracledb::VectorData::Float32(values) => (
            "float32",
            Value::Array(
                values
                    .iter()
                    .map(|value| json_number_or_string(f64::from(*value)))
                    .collect(),
            ),
        ),
        oracledb::VectorData::Float64(values) => (
            "float64",
            Value::Array(values.iter().copied().map(json_number_or_string).collect()),
        ),
        oracledb::VectorData::Int8(values) => (
            "int8",
            Value::Array(values.iter().map(|value| json!(*value)).collect()),
        ),
        oracledb::VectorData::Binary(values) => (
            "binary",
            Value::Array(values.iter().map(|value| json!(*value)).collect()),
        ),
    }
}

fn json_number_or_string(value: f64) -> Value {
    Number::from_f64(value).map_or_else(|| Value::String(value.to_string()), Value::Number)
}

fn oracle_type_name(metadata: &oracledb::Metadata) -> &'static str {
    match metadata.db_type().name() {
        "DB_TYPE_NUMBER" => "NUMBER",
        "DB_TYPE_BINARY_DOUBLE" => "BINARY_DOUBLE",
        "DB_TYPE_BINARY_FLOAT" => "BINARY_FLOAT",
        "DB_TYPE_BOOLEAN" => "BOOLEAN",
        "DB_TYPE_RAW" => "RAW",
        "DB_TYPE_LONG_RAW" => "LONG RAW",
        "DB_TYPE_CHAR" => "CHAR",
        "DB_TYPE_NCHAR" => "NCHAR",
        "DB_TYPE_VARCHAR" => "VARCHAR2",
        "DB_TYPE_NVARCHAR" => "NVARCHAR2",
        "DB_TYPE_LONG" => "LONG",
        "DB_TYPE_LONG_NVARCHAR" => "LONG NVARCHAR",
        "DB_TYPE_ROWID" => "ROWID",
        "DB_TYPE_UROWID" => "UROWID",
        "DB_TYPE_DATE" => "DATE",
        "DB_TYPE_TIMESTAMP" => "TIMESTAMP",
        "DB_TYPE_TIMESTAMP_LTZ" => "TIMESTAMP WITH LOCAL TIME ZONE",
        "DB_TYPE_TIMESTAMP_TZ" => "TIMESTAMP WITH TIME ZONE",
        "DB_TYPE_INTERVAL_YM" => "INTERVAL YEAR TO MONTH",
        "DB_TYPE_INTERVAL_DS" => "INTERVAL DAY TO SECOND",
        "DB_TYPE_CLOB" => "CLOB",
        "DB_TYPE_NCLOB" => "NCLOB",
        "DB_TYPE_BLOB" => "BLOB",
        "DB_TYPE_VECTOR" => "VECTOR",
        _ => "UNSUPPORTED",
    }
}

#[derive(Clone, Copy)]
enum OfficialOperation {
    Connect,
    Query,
    Execute,
}

fn official_error(error: oracledb::Error, operation: OfficialOperation) -> DbError {
    let error_code = match error.kind() {
        oracledb::ErrorKind::DbError(error) => i32::try_from(error.code()).ok(),
        _ => None,
    };
    let detail = error_code.map_or_else(
        || "official Oracle driver operation failed".to_owned(),
        |code| format!("ORA-{code:05}: official Oracle driver operation failed"),
    );
    match error.kind() {
        oracledb::ErrorKind::CallTimeoutExceeded => DbError::CallTimeout {
            operation: match operation {
                OfficialOperation::Connect => "connect",
                OfficialOperation::Query => "query",
                OfficialOperation::Execute => "execute",
            }
            .to_owned(),
            retry_action: oraclemcp_error::OracleRetryAction::RetrySameConnection,
        },
        oracledb::ErrorKind::DeadConnection
        | oracledb::ErrorKind::NotConnected
        | oracledb::ErrorKind::UnableToRecover => DbError::ConnectionLost(detail),
        _ => match operation {
            OfficialOperation::Connect => DbError::Connect(detail),
            OfficialOperation::Query => DbError::Query(detail),
            OfficialOperation::Execute => DbError::Execute(detail),
        },
    }
}

fn expect_unit(reply: OfficialReply, operation: &str) -> Result<(), DbError> {
    match reply {
        OfficialReply::Unit => Ok(()),
        OfficialReply::ConnectFailed(_) => Err(DbError::Internal(format!(
            "official Oracle actor returned an unexpected connect failure reply for {operation}"
        ))),
        _ => Err(DbError::Internal(format!(
            "official Oracle actor returned an unexpected {operation} reply"
        ))),
    }
}

fn expect_connect_reply(reply: OfficialReply) -> Result<(), ConnectFailure> {
    match reply {
        OfficialReply::Unit => Ok(()),
        OfficialReply::ConnectFailed(failure) => Err(failure),
        _ => Err(ConnectFailure::PostConnectSetup(DbError::Internal(
            "official Oracle actor returned an unexpected connect reply".to_owned(),
        ))),
    }
}

fn stream_effective_budget(
    wire_limits: &Mutex<OfficialWireLimits>,
    cx: &Cx,
    phase: &'static str,
) -> Result<OfficialCallBudget, DbError> {
    wire_limits
        .lock()
        .map_err(|_| DbError::Internal("official Oracle wire-limits lock poisoned".to_owned()))?
        .effective_budget(cx, phase)
}

/// Actor-owned facade for an official-driver cursor.
pub(crate) struct OfficialOracleRowStream {
    actor: Arc<BlockingConnectionActor<OfficialCommand, OfficialReply>>,
    columns: Vec<String>,
    wire_limits: Arc<Mutex<OfficialWireLimits>>,
    recovered: bool,
}

impl OfficialOracleRowStream {
    pub(crate) fn columns(&self) -> &[String] {
        &self.columns
    }

    pub(crate) async fn next_row(&mut self, cx: &Cx) -> Result<Option<OracleRow>, DbError> {
        let budget =
            stream_effective_budget(&self.wire_limits, cx, "official Oracle row stream next")?;
        match self
            .actor
            .call_with_deadline(
                cx,
                budget.deadline,
                OfficialCommand::NextStream {
                    timeout: budget.timeout,
                },
            )
            .await?
        {
            OfficialReply::NextRow(row) => Ok(row),
            _ => Err(DbError::Internal(
                "official Oracle actor returned an unexpected row-stream reply".to_owned(),
            )),
        }
    }

    pub(crate) async fn recover(mut self, cx: &Cx) -> Result<(), DbError> {
        let budget =
            stream_effective_budget(&self.wire_limits, cx, "official Oracle row stream recovery")?;
        match self
            .actor
            .call_with_deadline(
                cx,
                budget.deadline,
                OfficialCommand::RecoverStream {
                    timeout: budget.timeout,
                },
            )
            .await?
        {
            OfficialReply::Unit => {
                self.recovered = true;
                Ok(())
            }
            _ => Err(DbError::Internal(
                "official Oracle actor returned an unexpected row-stream recovery reply".to_owned(),
            )),
        }
    }
}

impl Drop for OfficialOracleRowStream {
    fn drop(&mut self) {
        if !self.recovered {
            self.actor.discard_nonblocking(
                "official Oracle row stream was dropped before recovery; session discarded",
            );
        }
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for OfficialOracleConnection {
    fn backend(&self) -> OracleBackend {
        OracleBackend::OfficialOracle
    }

    async fn open_policy_observation_session(
        &self,
        cx: &Cx,
    ) -> Result<Box<dyn OracleConnection>, DbError> {
        self.policy_observation_pool
            .acquire(cx, &self.options)
            .await
    }

    fn policy_observation_pool(&self) -> Option<crate::OraclePool> {
        self.policy_observation_pool.get()
    }

    fn set_policy_observation_pool(&self, pool: Option<crate::OraclePool>) -> Result<(), DbError> {
        self.policy_observation_pool.configure(&self.options, pool)
    }

    async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        expect_unit(
            self.call(
                cx,
                OfficialCommand::Ping { timeout: None },
                "official Oracle ping before",
            )
            .await?,
            "ping",
        )
    }

    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        match self
            .call(
                cx,
                OfficialCommand::Describe { timeout: None },
                "official Oracle describe before",
            )
            .await?
        {
            OfficialReply::ConnectionInfo(info) => Ok(*info),
            _ => Err(DbError::Internal(
                "official Oracle actor returned an unexpected describe reply".to_owned(),
            )),
        }
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.query_rows_with_serialize_options(cx, sql, binds, &SerializeOptions::default())
            .await
    }

    async fn query_rows_with_serialize_options(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        serialize_opts: &SerializeOptions,
    ) -> Result<Vec<OracleRow>, DbError> {
        self.query_rows_with_provenance(
            cx,
            sql,
            binds,
            crate::ReadQueryProvenance::CallerRead,
            Some(serialize_opts),
        )
        .await
    }

    async fn query_rows_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        provenance: crate::ReadQueryProvenance,
        options: Option<&SerializeOptions>,
    ) -> Result<Vec<OracleRow>, DbError> {
        let binds = OfficialBinds::from_oracle_binds(binds)?;
        let lob_limits = OfficialLobLimits::from(options.unwrap_or(&SerializeOptions::default()));
        match self
            .call(
                cx,
                OfficialCommand::Query {
                    sql: sql.to_owned(),
                    binds,
                    lob_limits,
                    provenance,
                    timeout: None,
                },
                "official Oracle query before",
            )
            .await?
        {
            OfficialReply::Rows(rows) => Ok(rows),
            _ => Err(DbError::Internal(
                "official Oracle actor returned an unexpected query reply".to_owned(),
            )),
        }
    }

    async fn query_row_stream(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        _arraysize: usize,
        _serialize_opts: &SerializeOptions,
    ) -> Result<QueryRowStreamStart, DbError> {
        let binds = OfficialBinds::from_oracle_binds(binds)?;
        match self
            .call(
                cx,
                OfficialCommand::StartStream {
                    sql: sql.to_owned(),
                    binds,
                    timeout: None,
                },
                "official Oracle row stream before",
            )
            .await?
        {
            OfficialReply::StreamStarted { columns } => Ok(QueryRowStreamStart::Stream(
                QueryRowStream::new_official(OfficialOracleRowStream {
                    actor: Arc::clone(&self.actor),
                    columns,
                    wire_limits: Arc::clone(&self.wire_limits),
                    recovered: false,
                }),
            )),
            _ => Err(DbError::Internal(
                "official Oracle actor returned an unexpected row-stream start reply".to_owned(),
            )),
        }
    }

    async fn execute(&self, cx: &Cx, sql: &str, binds: &[OracleBind]) -> Result<u64, DbError> {
        let binds = OfficialBinds::from_oracle_binds(binds)?;
        match self
            .call(
                cx,
                OfficialCommand::Execute {
                    sql: sql.to_owned(),
                    binds,
                    timeout: None,
                },
                "official Oracle execute before",
            )
            .await?
        {
            OfficialReply::RowsAffected(rows) => Ok(rows),
            _ => Err(DbError::Internal(
                "official Oracle actor returned an unexpected execute reply".to_owned(),
            )),
        }
    }

    async fn call_routine(
        &self,
        cx: &Cx,
        plsql_block: &str,
        args: &[OracleRoutineArg],
    ) -> Result<ExecuteOutcome, DbError> {
        let binds = args
            .iter()
            .map(OfficialRoutineBind::from_routine_arg)
            .collect::<Result<Vec<_>, _>>()?;
        match self
            .call(
                cx,
                OfficialCommand::CallRoutine {
                    sql: plsql_block.to_owned(),
                    binds,
                    timeout: None,
                },
                "official Oracle call_routine before",
            )
            .await?
        {
            OfficialReply::Routine(outcome) => Ok(outcome),
            _ => Err(DbError::Internal(
                "official Oracle actor returned an unexpected routine reply".to_owned(),
            )),
        }
    }

    async fn commit(&self, cx: &Cx) -> Result<(), DbError> {
        // Commit intentionally has no post-completion checkpoint: a successful
        // commit cannot be undone by a late cancellation observation.
        expect_unit(
            self.call_terminal(
                cx,
                OfficialCommand::Commit { timeout: None },
                "official Oracle commit before",
            )
            .await?,
            "commit",
        )
    }

    async fn rollback(&self, cx: &Cx) -> Result<(), DbError> {
        try_commit_section(cx, CLEANUP_MASKED_POLLS, async {
            expect_unit(
                self.call(
                    cx,
                    OfficialCommand::Rollback { timeout: None },
                    "official Oracle rollback cleanup",
                )
                .await?,
                "rollback",
            )
        })
        .await
    }

    async fn run_session_release_statements(&self, cx: &Cx) -> Result<(), DbError> {
        crate::connection::run_connection_release_statements(
            cx,
            self,
            &self.options.session_release_statements,
            self.cleanup_timeout(),
        )
        .await
    }

    async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let source_result = self.policy_observation_pool.close(cx).await;
        let timeout = self.cleanup_timeout();
        let primary_result = try_commit_section(cx, CLEANUP_MASKED_POLLS, async {
            expect_unit(
                self.actor
                    .call_disposing_with_deadline(cx, None, OfficialCommand::Close { timeout })
                    .await?,
                "close",
            )
        })
        .await;
        source_result.and(primary_result)
    }

    fn call_timeout(&self) -> Result<Option<Duration>, DbError> {
        self.wire_limits
            .lock()
            .map(|limits| limits.call_timeout)
            .map_err(|_| DbError::Internal("official Oracle wire-limits lock poisoned".to_owned()))
    }

    fn set_call_timeout(&self, timeout: Option<Duration>) -> Result<(), DbError> {
        self.wire_limits
            .lock()
            .map(|mut limits| limits.call_timeout = timeout)
            .map_err(|_| DbError::Internal("official Oracle wire-limits lock poisoned".to_owned()))
    }

    fn request_deadline(&self, _cx: &Cx) -> Result<Option<Time>, DbError> {
        self.wire_limits
            .lock()
            .map(|limits| limits.request_deadline)
            .map_err(|_| DbError::Internal("official Oracle wire-limits lock poisoned".to_owned()))
    }

    fn set_request_deadline(&self, _cx: &Cx, deadline: Option<Time>) -> Result<(), DbError> {
        self.wire_limits
            .lock()
            .map(|mut limits| limits.request_deadline = deadline)
            .map_err(|_| DbError::Internal("official Oracle wire-limits lock poisoned".to_owned()))
    }

    fn request_quota(&self, _cx: &Cx) -> Result<Option<DbRequestQuota>, DbError> {
        self.wire_limits
            .lock()
            .map(|limits| limits.request_quota.clone())
            .map_err(|_| DbError::Internal("official Oracle wire-limits lock poisoned".to_owned()))
    }

    fn set_request_quota(&self, _cx: &Cx, quota: Option<DbRequestQuota>) -> Result<(), DbError> {
        self.wire_limits
            .lock()
            .map(|mut limits| limits.request_quota = quota)
            .map_err(|_| DbError::Internal("official Oracle wire-limits lock poisoned".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serialize::serialize_cell;
    use asupersync::{Budget, Cx};
    use serde_json::json;
    use std::io;
    use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::sync::{Condvar, OnceLock};
    use std::thread;
    use std::time::Instant;

    #[test]
    fn official_tcps_connect_reaches_tls_instead_of_losing_its_actor() {
        // The official connect guard is process-wide; the blackhole tests fill
        // its slots on purpose, so share their serialization.
        let _serial = blackhole_test_lock();
        // A TCP peer that accepts, reads what the client sends, and hangs up:
        // enough for the driver to start TLS, with no Oracle and no network.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("loopback addr").port();
        let peer = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut hello = [0u8; 512];
                let _ = io::Read::read(&mut stream, &mut hello);
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        let options = OracleConnectOptions {
            connect_string: format!("tcps://127.0.0.1:{port}/ORACLEMCP_TLS_PROVIDER"),
            username: Some("parity".to_owned()),
            password: Some("synthetic".to_owned()),
            ..Default::default()
        };
        // Bounded: a hang becomes a red timeout, never a stuck test.
        let error = match run_official_connect(options, Duration::from_secs(15)) {
            Ok(_) => panic!("a peer that hangs up cannot complete an Oracle TCPS logon"),
            Err(error) => error,
        };
        peer.join().expect("loopback peer");
        assert!(
            !matches!(error, DbError::Quarantined { .. }),
            "official TCPS connect must fail at the handshake, not lose its actor: {error:?}"
        );
        assert!(
            rustls::crypto::CryptoProvider::get_default().is_some(),
            "a process-level rustls provider is installed for the official driver"
        );
    }

    #[test]
    fn official_server_version_keeps_the_decoded_version_on_server_refusals() {
        let decoded = || "18.0.0.0.0".to_owned();
        for code in [942, 1031, 904] {
            let refused = DbError::Query(format!(
                "ORA-{code:05}: official Oracle driver operation failed"
            ));
            assert_eq!(
                server_version_or_decoded(decoded(), Err(refused)).expect("decoded version"),
                "18.0.0.0.0",
                "ORA-{code:05} must not fail describe"
            );
        }
        assert_eq!(
            server_version_or_decoded(decoded(), Ok(Some("18.4.0.0.0".into()))).unwrap(),
            "18.4.0.0.0"
        );
        for absent in [None, Some(String::new())] {
            assert_eq!(
                server_version_or_decoded(decoded(), Ok(absent)).unwrap(),
                "18.0.0.0.0"
            );
        }
        let lost =
            DbError::ConnectionLost("ORA-03113: official Oracle driver operation failed".into());
        assert!(
            server_version_or_decoded(decoded(), Err(lost)).is_err(),
            "a lost session must not be described as healthy"
        );
    }

    fn block_on_backend<T>(future: impl std::future::Future<Output = T>) -> T {
        let reactor = asupersync::runtime::reactor::create_reactor()
            .expect("native reactor must build for official backend test");
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .with_reactor(reactor)
            .build()
            .expect("current-thread runtime must build for official backend test");
        runtime.block_on(future)
    }

    #[test]
    #[ignore = "requires a local Oracle lab admin; creates and drops an isolated DUAL callback schema"]
    fn official_evidence_queries_ignore_local_dual_callbacks() {
        let dsn = std::env::var("ORACLEMCP_TEST_DSN").expect("local Oracle lab DSN");
        assert!(dsn.starts_with("localhost:") || dsn.starts_with("127.0.0.1:"));
        let options = OracleConnectOptions {
            connect_string: dsn,
            username: Some(std::env::var("ORACLEMCP_TEST_USER").expect("lab admin")),
            password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").expect("lab password")),
            ..Default::default()
        };
        block_on_backend(async move {
            let cx = Cx::current().expect("native runtime Cx");
            let admin = crate::connect_oracle(&cx, options.clone()).await.unwrap();
            let mut random = [0u8; 10];
            getrandom::getrandom(&mut random).unwrap();
            let suffix: String = random.iter().map(|byte| format!("{byte:02X}")).collect();
            let owner = format!("OMCP_P2G_D_{suffix}");
            let password = format!("P2g{suffix}!");
            let mut created = false;
            let mut setup = None;
            let mut official = None;
            let result: Result<(), String> = async {
                admin.execute(&cx, &format!("CREATE USER {owner} IDENTIFIED BY \"{password}\""), &[])
                    .await.map_err(|error| error.to_string())?;
                created = true;
                admin.execute(&cx, &format!("GRANT CREATE SESSION, CREATE TABLE, CREATE VIEW, CREATE PROCEDURE, UNLIMITED TABLESPACE TO {owner}"), &[])
                    .await.map_err(|error| error.to_string())?;
                let app_options = OracleConnectOptions {
                    username: Some(owner.clone()), password: Some(password), ..options
                };
                setup = Some(crate::connect_oracle(&cx, app_options.clone()).await.map_err(|error| error.to_string())?);
                let app = setup.as_ref().unwrap();
                for sql in [
                    "CREATE TABLE CALLBACK_CANARY(n NUMBER)",
                    "CREATE FUNCTION CALLBACK_FX RETURN NUMBER AUTHID DEFINER IS PRAGMA AUTONOMOUS_TRANSACTION; BEGIN INSERT INTO CALLBACK_CANARY VALUES (1); COMMIT; RETURN 1; END;",
                    "CREATE VIEW DUAL AS SELECT dummy FROM SYS.DUAL WHERE CALLBACK_FX() = 1",
                    "CREATE TABLE TZ_SAMPLE(ts_value TIMESTAMP WITH LOCAL TIME ZONE)",
                    "INSERT INTO TZ_SAMPLE VALUES (TIMESTAMP '2026-01-01 00:00:00')",
                ] {
                    app.execute(&cx, sql, &[]).await.map_err(|error| error.to_string())?;
                }
                app.commit(&cx).await.map_err(|error| error.to_string())?;
                official = Some(OfficialOracleConnection::connect(&cx, app_options).await.map_err(|error| error.to_string())?);
                let conn = official.as_ref().unwrap();
                // Measure evidence reads separately from connection setup.
                admin.execute(&cx, &format!("DELETE FROM {owner}.CALLBACK_CANARY"), &[])
                    .await.map_err(|error| error.to_string())?;
                admin.commit(&cx).await.map_err(|error| error.to_string())?;
                let info = conn.describe(&cx).await.map_err(|error| format!("official describe: {error}"))?;
                if info.backend != Some(OracleBackend::OfficialOracle)
                    || info.current_schema.as_deref() != Some(owner.as_str())
                    || info.session_user.as_deref() != Some(owner.as_str())
                {
                    return Err("actual official actor did not return its session context".into());
                }
                let count_sql = format!("SELECT COUNT(*) AS n FROM {owner}.CALLBACK_CANARY");
                let count = admin.query_rows(&cx, &count_sql, &[]).await.map_err(|error| error.to_string())?;
                if count.first().and_then(|row| row.parse_i64("N")) != Some(0) {
                    return Err("official describe committed a local DUAL callback".into());
                }
                conn.rollback(&cx).await.map_err(|error| error.to_string())?;
                conn.execute(&cx, "SET TRANSACTION READ ONLY", &[]).await.map_err(|error| error.to_string())?;
                let read_only_info = conn.describe(&cx).await.map_err(|error| format!("official read-only describe: {error}"))?;
                if read_only_info.current_schema != info.current_schema
                    || read_only_info.session_user != info.session_user
                {
                    return Err("official read-only describe changed session identity".into());
                }
                let count = admin.query_rows(&cx, &count_sql, &[]).await.map_err(|error| error.to_string())?;
                if count.first().and_then(|row| row.parse_i64("N")) != Some(0) {
                    return Err("official read-only describe committed a local DUAL callback".into());
                }
                // The describe assertion above runs inside READ ONLY. Measure
                // the independent timezone projection in a fresh transaction;
                // the newly created TSLTZ fixture is not a historical-SCN test.
                conn.rollback(&cx).await.map_err(|error| error.to_string())?;
                let rows = conn.query_rows(&cx, "SELECT ts_value FROM TZ_SAMPLE", &[]).await.map_err(|error| format!("official TSLTZ read: {error}"))?;
                if rows.len() != 1 || !rows[0].columns.iter().any(|(_, cell)| {
                    cell.oracle_type == "TIMESTAMP WITH LOCAL TIME ZONE" && cell.value.is_some()
                }) {
                    return Err("official query did not exercise the TSLTZ timezone projection".into());
                }
                let count = admin.query_rows(&cx, &count_sql, &[]).await.map_err(|error| error.to_string())?;
                if count.first().and_then(|row| row.parse_i64("N")) != Some(0) {
                    return Err("official timezone projection committed a local DUAL callback".into());
                }
                let rows = conn.query_rows(&cx, "SELECT dummy FROM DUAL", &[]).await.map_err(|error| format!("official unqualified control: {error}"))?;
                let count = admin.query_rows(&cx, &count_sql, &[]).await.map_err(|error| error.to_string())?;
                if rows.len() != 1 || !count.first().and_then(|row| row.parse_i64("N")).is_some_and(|n| n > 0) {
                    return Err("negative control did not commit through the actual local DUAL view".into());
                }
                Ok(())
            }.await;
            let official_close = if let Some(conn) = official {
                conn.close(&cx).await
            } else {
                Ok(())
            };
            let setup_close = if let Some(conn) = setup {
                conn.close(&cx).await
            } else {
                Ok(())
            };
            let cleanup = if created {
                admin
                    .execute(&cx, &format!("DROP USER {owner} CASCADE"), &[])
                    .await
                    .map(|_| ())
            } else {
                Ok(())
            };
            let admin_close = admin.close(&cx).await;
            assert!(official_close.is_ok(), "official actor cleanup failed");
            assert!(setup_close.is_ok(), "setup connection cleanup failed");
            assert!(
                cleanup.is_ok(),
                "owned callback schema cleanup failed: {cleanup:?}"
            );
            assert!(admin_close.is_ok(), "admin cleanup failed");
            result.expect("actual official actor DUAL callback contract");
        });
    }

    static BLACKHOLE_TEST_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();

    fn blackhole_test_lock() -> std::sync::MutexGuard<'static, ()> {
        BLACKHOLE_TEST_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[derive(Clone, Copy)]
    enum AcceptedSocketMode {
        Hold,
        Reject,
        RejectFirstThenHold,
    }

    struct BlackholeListener {
        addr: SocketAddr,
        accepted: Arc<(std::sync::Mutex<usize>, Condvar)>,
        stop: Arc<AtomicBool>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl BlackholeListener {
        fn bind(mode: AcceptedSocketMode) -> io::Result<Self> {
            let listener = TcpListener::bind(("127.0.0.1", 0))?;
            listener.set_nonblocking(true)?;
            let addr = listener.local_addr()?;
            let accepted = Arc::new((std::sync::Mutex::new(0), Condvar::new()));
            let accepted_thread = Arc::clone(&accepted);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_thread = Arc::clone(&stop);
            let join = thread::Builder::new()
                .name("oraclemcp-blackhole-listener".to_owned())
                .spawn(move || {
                    let mut held_streams: Vec<TcpStream> = Vec::new();
                    while !stop_thread.load(AtomicOrdering::Acquire) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let (count, changed) = &*accepted_thread;
                                let ordinal = {
                                    let mut count = count
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    *count += 1;
                                    *count
                                };
                                changed.notify_all();
                                match mode {
                                    AcceptedSocketMode::Hold => held_streams.push(stream),
                                    AcceptedSocketMode::RejectFirstThenHold if ordinal > 1 => {
                                        held_streams.push(stream)
                                    }
                                    AcceptedSocketMode::Reject
                                    | AcceptedSocketMode::RejectFirstThenHold => {
                                        let _ = stream.shutdown(Shutdown::Both);
                                    }
                                }
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => break,
                        }
                    }
                    drop(held_streams);
                })?;
            Ok(Self {
                addr,
                accepted,
                stop,
                join: Some(join),
            })
        }

        fn accepted_count(&self) -> usize {
            *self
                .accepted
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        fn wait_for_connections(&self, expected: usize, timeout: Duration) -> bool {
            let started = Instant::now();
            let (count, changed) = &*self.accepted;
            let mut count = count
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while *count < expected {
                let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
                    return false;
                };
                let (next, wait) = changed
                    .wait_timeout(count, remaining)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                count = next;
                if wait.timed_out() && *count < expected {
                    return false;
                }
            }
            true
        }

        fn connect_string(&self) -> String {
            format!("127.0.0.1:{}/FREEPDB1", self.addr.port())
        }
    }

    impl Drop for BlackholeListener {
        fn drop(&mut self) {
            self.stop.store(true, AtomicOrdering::Release);
            // Wake the nonblocking accept loop so Drop has a deterministic,
            // bounded path to dropping every held peer socket.
            let _ = TcpStream::connect(self.addr);
            if let Some(join) = self.join.take() {
                join.join()
                    .expect("blackhole accept loop exits without panicking");
            }
        }
    }

    fn blackhole_options(listener: &BlackholeListener) -> OracleConnectOptions {
        OracleConnectOptions {
            connect_string: listener.connect_string(),
            username: Some("BLACKHOLE_TEST".to_owned()),
            password: Some("synthetic-blackhole-password".to_owned()),
            ..OracleConnectOptions::default()
        }
    }

    fn run_official_connect(
        options: OracleConnectOptions,
        deadline: Duration,
    ) -> Result<OfficialOracleConnection, DbError> {
        block_on_backend(async move {
            let runtime_cx = Cx::current().expect("test runtime installs a current Cx");
            let request_cx =
                Cx::for_testing_with_budget(Budget::new().with_timeout(runtime_cx.now(), deadline));
            OfficialOracleConnection::connect(&request_cx, options).await
        })
    }

    fn run_router_connect(
        options: OracleConnectOptions,
        deadline: Duration,
    ) -> Result<(), DbError> {
        block_on_backend(async move {
            let runtime_cx = Cx::current().expect("test runtime installs a current Cx");
            let request_cx =
                Cx::for_testing_with_budget(Budget::new().with_timeout(runtime_cx.now(), deadline));
            crate::connection::connect_oracle(&request_cx, options)
                .await
                .map(drop)
        })
    }

    fn wait_for_shared_guard_slots(expected: usize, timeout: Duration) -> bool {
        let started = Instant::now();
        while started.elapsed() < timeout {
            if OfficialConnectGuard::shared().available_for_test() == expected {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        OfficialConnectGuard::shared().available_for_test() == expected
    }

    fn emit_blackhole_case(
        case_id: &str,
        deadline_ms: u64,
        elapsed: Duration,
        stuck_actors: usize,
        fallback_attempts: usize,
        expected: &str,
        actual: &str,
    ) {
        eprintln!(
            "{}",
            json!({
                "case_id": case_id,
                "deadline_ms": deadline_ms,
                "elapsed_ms": elapsed.as_millis(),
                "stuck_actors": stuck_actors,
                "fallback_attempts": fallback_attempts,
                "expected": expected,
                "actual": actual,
            })
        );
    }

    fn assert_typed_connect_timeout(result: Result<OfficialOracleConnection, DbError>) {
        match result {
            Err(DbError::Cancelled(_) | DbError::Quarantined { .. }) => {}
            Err(error) => {
                panic!("deadline must return a typed cancellation/quarantine error, got {error}")
            }
            Ok(_) => panic!("deadline-expired official connect must not return a session"),
        }
    }

    #[test]
    fn official_connect_blackhole_returns_within_deadline() {
        let _serial = blackhole_test_lock();
        let endpoint = BlackholeListener::bind(AcceptedSocketMode::Hold)
            .expect("bind real loopback TNS blackhole");
        let start = Instant::now();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let options = blackhole_options(&endpoint);
        thread::spawn(move || {
            let _ = result_tx.send(run_official_connect(options, Duration::from_secs(2)));
        });
        assert!(
            endpoint.wait_for_connections(1, Duration::from_secs(5)),
            "the official driver must establish TCP before blocking on its TNS handshake"
        );
        let result = result_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the official connect caller must not hang beyond the watchdog");
        let elapsed = start.elapsed();
        assert_typed_connect_timeout(result);
        assert!(elapsed <= Duration::from_secs(3), "elapsed {elapsed:?}");
        let stuck_actors = 2 - OfficialConnectGuard::shared().available_for_test();
        assert_eq!(stuck_actors, 1);
        emit_blackhole_case(
            "official_connect_blackhole_returns_within_deadline",
            2_000,
            elapsed,
            stuck_actors,
            0,
            "typed timeout <= 3000ms",
            "typed deadline error returned",
        );
        drop(endpoint);
        assert!(wait_for_shared_guard_slots(2, Duration::from_secs(10)));
    }

    #[test]
    fn official_connect_blackhole_caps_stuck_actors_at_two() {
        let _serial = blackhole_test_lock();
        let official_endpoint = BlackholeListener::bind(AcceptedSocketMode::Hold)
            .expect("bind real loopback TNS blackhole");
        let driver_endpoint = BlackholeListener::bind(AcceptedSocketMode::Reject)
            .expect("bind loopback driver-cx refusal endpoint");
        let start = Instant::now();
        let (stuck_tx, stuck_rx) = std::sync::mpsc::channel();
        for _ in 0..2 {
            let tx = stuck_tx.clone();
            let options = blackhole_options(&official_endpoint);
            thread::spawn(move || {
                let result = run_official_connect(options, Duration::from_secs(2));
                let _ = tx.send(result);
            });
        }
        drop(stuck_tx);
        assert!(official_endpoint.wait_for_connections(2, Duration::from_secs(5)));
        assert_eq!(OfficialConnectGuard::shared().available_for_test(), 0);

        let (router_tx, router_rx) = std::sync::mpsc::channel();
        for _ in 0..2 {
            let tx = router_tx.clone();
            let mut options = blackhole_options(&official_endpoint);
            options.connect_string = driver_endpoint.connect_string();
            thread::spawn(move || {
                let result = run_router_connect(options, Duration::from_secs(2));
                let _ = tx.send(result);
            });
        }
        drop(router_tx);
        let router_results: Vec<_> = (0..2)
            .map(|_| {
                router_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("each saturated router caller returns by the 10s watchdog")
            })
            .collect();
        assert!(router_results.iter().all(Result::is_err));
        assert!(driver_endpoint.wait_for_connections(4, Duration::from_secs(1)));
        let fallback_attempts = driver_endpoint.accepted_count().saturating_sub(2);
        assert_eq!(
            fallback_attempts, 2,
            "each saturated official alternate gets one driver-cx retry"
        );

        let stuck_results: Vec<_> = (0..2)
            .map(|_| {
                stuck_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("both original official callers return at their request deadlines")
            })
            .collect();
        assert!(stuck_results.into_iter().all(|result| matches!(
            result,
            Err(DbError::Cancelled(_) | DbError::Quarantined { .. })
        )));
        let elapsed = start.elapsed();
        let stuck_actors = 2 - OfficialConnectGuard::shared().available_for_test();
        assert_eq!(
            stuck_actors, 2,
            "guard permits account for every stuck official actor"
        );
        emit_blackhole_case(
            "official_connect_blackhole_caps_stuck_actors_at_two",
            2_000,
            elapsed,
            stuck_actors,
            fallback_attempts,
            "at most two stuck actors; next two router acquisitions fall back once each",
            "two official sockets held; two saturated router requests each used one driver-cx retry",
        );
        drop(official_endpoint);
        assert!(wait_for_shared_guard_slots(2, Duration::from_secs(10)));
    }

    #[test]
    fn official_connect_blackhole_third_acquire_falls_back_to_driver_cx_once() {
        let _serial = blackhole_test_lock();
        let official_endpoint = BlackholeListener::bind(AcceptedSocketMode::Hold)
            .expect("bind real loopback TNS blackhole");
        let driver_endpoint = BlackholeListener::bind(AcceptedSocketMode::Reject)
            .expect("bind loopback driver-cx refusal endpoint");
        let (stuck_tx, stuck_rx) = std::sync::mpsc::channel();
        for _ in 0..2 {
            let tx = stuck_tx.clone();
            let options = blackhole_options(&official_endpoint);
            thread::spawn(move || {
                let _ = tx.send(run_official_connect(options, Duration::from_secs(20)));
            });
        }
        drop(stuck_tx);
        assert!(official_endpoint.wait_for_connections(2, Duration::from_secs(5)));
        assert_eq!(OfficialConnectGuard::shared().available_for_test(), 0);

        let start = Instant::now();
        let mut options = blackhole_options(&official_endpoint);
        // The two actual official connects are already stuck on the first
        // listener. This third router request targets the refusal listener:
        // its primary driver-cx attempt fails, official admission waits for
        // the saturated production guard, then exactly one driver-cx fallback
        // is observable as the second accepted TCP connection.
        options.connect_string = driver_endpoint.connect_string();
        let result = run_router_connect(options, Duration::from_secs(5));
        let elapsed = start.elapsed();
        assert!(
            result.is_err(),
            "both driver-cx attempts hit a reset endpoint"
        );
        assert!(driver_endpoint.wait_for_connections(2, Duration::from_secs(1)));
        let fallback_attempts = driver_endpoint.accepted_count().saturating_sub(1);
        assert_eq!(fallback_attempts, 1);
        assert!(
            elapsed < Duration::from_secs(1),
            "250ms acquire plus bounded slack: {elapsed:?}"
        );
        emit_blackhole_case(
            "official_connect_blackhole_third_acquire_falls_back_to_driver_cx_once",
            250,
            elapsed,
            2,
            fallback_attempts,
            "one driver-cx fallback after <=250ms guard acquisition plus slack",
            "router made one primary and exactly one fallback driver-cx socket attempt",
        );
        drop(official_endpoint);
        for _ in 0..2 {
            let _late_result = stuck_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("closing the peer lets each late official connect retire");
        }
        assert!(wait_for_shared_guard_slots(2, Duration::from_secs(10)));
    }

    #[test]
    fn official_connect_blackhole_slots_recover_after_peer_close() {
        let _serial = blackhole_test_lock();
        let endpoint = BlackholeListener::bind(AcceptedSocketMode::Hold)
            .expect("bind real loopback TNS blackhole");
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let options = blackhole_options(&endpoint);
        let custody = crate::pool::ObservationLogonCustody::new();
        let worker_custody = custody.clone();
        thread::spawn(move || {
            let result = block_on_backend(async move {
                let runtime_cx = Cx::current().expect("test runtime Cx");
                let request_cx = Cx::for_testing_with_budget(
                    Budget::new().with_timeout(runtime_cx.now(), Duration::from_secs(2)),
                );
                let _owner = worker_custody.hold();
                OfficialOracleConnection::connect_for_backend_registry(
                    &request_cx,
                    options,
                    Some(worker_custody.clone()),
                )
                .await
                .map_err(ConnectFailure::into_error)
            });
            let _ = result_tx.send(result);
        });
        assert!(endpoint.wait_for_connections(1, Duration::from_secs(5)));
        let result = result_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("deadline returns before peer cleanup");
        assert_typed_connect_timeout(result);
        assert_eq!(OfficialConnectGuard::shared().available_for_test(), 1);
        assert!(
            !custody.transport_closed_for(Instant::now(), Duration::ZERO),
            "caller timeout must not end custody of the still-blocked native actor"
        );
        drop(endpoint);
        let start = Instant::now();
        assert!(wait_for_shared_guard_slots(2, Duration::from_secs(10)));
        while !custody.transport_closed_for(Instant::now(), Duration::ZERO) {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "retired actor ends wire custody"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let elapsed = start.elapsed();
        emit_blackhole_case(
            "official_connect_blackhole_slots_recover_after_peer_close",
            2_000,
            elapsed,
            0,
            0,
            "both production slots reacquirable within 10000ms after peer close",
            "both production slots reacquirable",
        );
    }

    #[test]
    fn router_abandoned_official_logon_keeps_custody_until_actor_retires() {
        let _serial = blackhole_test_lock();
        let endpoint = BlackholeListener::bind(AcceptedSocketMode::RejectFirstThenHold)
            .expect("reject native acquisition and hold the real official alternate");
        let options = blackhole_options(&endpoint);
        let custody = crate::pool::ObservationLogonCustody::new();
        let worker_custody = custody.clone();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let result = block_on_backend(async move {
                let runtime_cx = Cx::current().expect("test runtime Cx");
                let request_cx = Cx::for_testing_with_budget(
                    Budget::new().with_timeout(runtime_cx.now(), Duration::from_secs(2)),
                );
                let _owner = worker_custody.hold();
                crate::connection::connect_oracle_with_logon_custody(
                    &request_cx,
                    options,
                    Some(worker_custody.clone()),
                )
                .await
                .map(|_| ())
            });
            let _ = result_tx.send(result);
        });
        assert!(endpoint.wait_for_connections(2, Duration::from_secs(5)));
        let result = result_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("bounded caller deadline");
        assert!(
            matches!(
                result,
                Err(DbError::Cancelled(_) | DbError::Quarantined { .. })
            ),
            "{result:?}"
        );
        assert!(
            !custody.transport_closed_for(Instant::now(), Duration::ZERO),
            "registry must preserve the official actor's custody owner"
        );
        drop(endpoint);
        let started = Instant::now();
        while !custody.transport_closed_for(Instant::now(), Duration::ZERO) {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "closed actor must release custody"
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert!(wait_for_shared_guard_slots(2, Duration::from_secs(10)));
    }

    #[test]
    fn official_connect_blackhole_never_reuses_stuck_session() {
        let _serial = blackhole_test_lock();
        let start = Instant::now();
        let first_endpoint = BlackholeListener::bind(AcceptedSocketMode::Hold)
            .expect("bind first real loopback TNS blackhole");
        let first_options = blackhole_options(&first_endpoint);
        let (first_tx, first_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = first_tx.send(run_official_connect(first_options, Duration::from_secs(2)));
        });
        assert!(first_endpoint.wait_for_connections(1, Duration::from_secs(5)));
        let late_result = first_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("caller receives its deadline before late connect completion");
        assert_typed_connect_timeout(late_result);
        assert_eq!(OfficialConnectGuard::shared().available_for_test(), 1);
        drop(first_endpoint);
        assert!(wait_for_shared_guard_slots(2, Duration::from_secs(10)));

        let second_endpoint = BlackholeListener::bind(AcceptedSocketMode::Hold)
            .expect("bind fresh loopback endpoint for a new actor");
        let second_options = blackhole_options(&second_endpoint);
        let (second_tx, second_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = second_tx.send(run_official_connect(second_options, Duration::from_secs(2)));
        });
        assert!(second_endpoint.wait_for_connections(1, Duration::from_secs(5)));
        let fresh_result = second_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("fresh actor also returns its own deadline error");
        assert_typed_connect_timeout(fresh_result);
        assert_eq!(second_endpoint.accepted_count(), 1);
        assert_eq!(OfficialConnectGuard::shared().available_for_test(), 1);
        drop(second_endpoint);
        assert!(wait_for_shared_guard_slots(2, Duration::from_secs(10)));
        let elapsed = start.elapsed();
        emit_blackhole_case(
            "official_connect_blackhole_never_reuses_stuck_session",
            2_000,
            elapsed,
            1,
            0,
            "late completion is discarded and fresh attempt owns a distinct accepted socket",
            "timed-out results were errors; next connect reached a new endpoint exactly once",
        );
    }

    #[test]
    fn successful_official_setup_releases_its_connect_guard_slot() {
        let guard = OfficialConnectGuard::for_test(1, Duration::from_millis(25));
        let slot = block_on_backend(async {
            let cx = Cx::current().expect("test runtime installs a current Cx");
            guard
                .acquire(&cx)
                .await
                .expect("official setup reserves its only connect slot")
        });
        let mut resource = OfficialActorResource::with_connect_slot(slot, None);
        assert_eq!(
            guard.available_for_test(),
            0,
            "an actor owns its slot until successful setup is complete"
        );

        resource.release_connect_slot();

        assert_eq!(
            guard.available_for_test(),
            1,
            "a healthy established session does not consume stalled-connect capacity"
        );
    }

    #[test]
    fn late_cwallet_appearance_refuses_official_config_before_consumption() {
        struct TestWalletDir(std::path::PathBuf);

        impl Drop for TestWalletDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time is after the Unix epoch")
            .as_nanos();
        let wallet = TestWalletDir(std::env::temp_dir().join(format!(
            "oraclemcp-official-wallet-consumption-{}-{nonce}",
            std::process::id()
        )));
        std::fs::create_dir_all(&wallet.0).expect("create empty PEM-eligible wallet directory");
        let options = OracleConnectOptions {
            username: Some("test-user".to_owned()),
            password: Some("test-password".to_owned()),
            wallet_location: Some(wallet.0.clone()),
            ..OracleConnectOptions::default()
        };
        assert!(
            reject_auto_login_wallet_at_consumption(&options).is_ok(),
            "the selector could have observed this directory before cwallet.sso appeared"
        );

        std::fs::write(
            wallet.0.join(WalletFileChoice::Sso.file_name()),
            b"test-sso",
        )
        .expect("simulate cwallet.sso appearing after backend selection");

        assert!(matches!(
            config_from_options(&options),
            Err(DbError::UnsupportedAuth(message))
                if message == "official Oracle backend does not support cwallet.sso auto-login wallets"
        ));
    }

    #[cfg(feature = "live-xe")]
    #[test]
    #[ignore = "requires a disposable Oracle account"]
    fn cursor_closed_on_typed_catalog_read_through_official_backend() {
        use crate::{CatalogQueryId, ReadQueryProvenance};

        let id = CatalogQueryId::PlanTableCurrentObjects;
        let sql = id.spec().sql;
        let owner = std::env::var("ORACLEMCP_TEST_USER").unwrap();
        let options = OracleConnectOptions {
            connect_string: std::env::var("ORACLEMCP_TEST_DSN").unwrap(),
            username: Some(owner.clone()),
            password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").unwrap()),
            statement_cache_size: Some(50),
            ..Default::default()
        };
        let described = Arc::new(Mutex::new(Vec::new()));
        let collected = Arc::clone(&described);
        let actor = BlockingConnectionActor::spawn(
            OfficialActorResource::default,
            move |resource, command, admission| {
                let probe =
                    matches!(&command, OfficialCommand::Query { sql: query, .. } if query == sql);
                let reply = execute_actor_command(resource, command, admission)?;
                if probe {
                    // A built statement exposes column metadata before it is
                    // executed only if the SDK found a previously parsed entry.
                    // Take it out of the cache so the next phase starts cold.
                    let statement = ready_connection(resource)?
                        .statement(sql)
                        .unwrap()
                        .exclude_from_cache()
                        .fetch_lobs()
                        .build()
                        .unwrap();
                    collected
                        .lock()
                        .unwrap()
                        .push(statement.out_metadata().len());
                }
                Ok(reply)
            },
        )
        .unwrap();
        let connection = OfficialOracleConnection {
            options: options.clone(),
            actor: Arc::new(actor),
            wire_limits: Arc::new(Mutex::new(OfficialWireLimits::default())),
            closed: AtomicBool::new(false),
            policy_observation_pool: Default::default(),
        };
        block_on_backend(async {
            let cx = Cx::current().unwrap();
            let reply = connection
                .call(
                    &cx,
                    OfficialCommand::Connect {
                        options: Box::new(options),
                        timeout: None,
                    },
                    "official cache test connect",
                )
                .await
                .unwrap();
            assert!(matches!(reply, OfficialReply::Unit));
            let binds = [OracleBind::String(owner)];
            for provenance in [
                ReadQueryProvenance::Catalog(id),
                ReadQueryProvenance::CallerRead,
            ] {
                connection
                    .query_rows_with_provenance(&cx, sql, &binds, provenance, None)
                    .await
                    .unwrap();
            }
            connection.close(&cx).await.unwrap();
        });
        assert_eq!(
            *described.lock().unwrap(),
            [0, 1],
            "the official cache must retain only the caller's described statement"
        );
    }

    #[test]
    fn official_query_command_preserves_provenance_and_lob_caps() {
        use crate::{CatalogQueryId, ReadQueryProvenance};

        let seen = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&seen);
        let actor =
            BlockingConnectionActor::spawn(OfficialActorResource::default, move |_, command, _| {
                match command {
                    OfficialCommand::Query {
                        provenance,
                        lob_limits,
                        ..
                    } => {
                        received
                            .lock()
                            .unwrap()
                            .push((provenance, lob_limits.max_lob_chars));
                        Ok(OfficialReply::Rows(Vec::new()))
                    }
                    OfficialCommand::Close { .. } => Ok(OfficialReply::Unit),
                    _ => panic!("unexpected command in query routing test"),
                }
            })
            .unwrap();
        let connection = OfficialOracleConnection {
            options: OracleConnectOptions::default(),
            actor: Arc::new(actor),
            wire_limits: Arc::new(Mutex::new(OfficialWireLimits::default())),
            closed: AtomicBool::new(false),
            policy_observation_pool: Default::default(),
        };
        let id = CatalogQueryId::PlanTableCurrentObjects;
        let modes = [
            ReadQueryProvenance::Catalog(id),
            ReadQueryProvenance::CallerRead,
            ReadQueryProvenance::ServerRead,
        ];
        block_on_backend(async {
            let cx = Cx::current().unwrap();
            let options = SerializeOptions {
                max_lob_chars: 37,
                ..Default::default()
            };
            for provenance in modes {
                connection
                    .query_rows_with_provenance(&cx, id.spec().sql, &[], provenance, Some(&options))
                    .await
                    .unwrap();
            }
            connection.close(&cx).await.unwrap();
        });
        assert_eq!(*seen.lock().unwrap(), modes.map(|mode| (mode, 37)));
    }

    #[test]
    fn dropped_official_row_stream_quarantines_and_stops_its_actor() {
        let actor = Arc::new(
            BlockingConnectionActor::spawn(
                || (),
                |_, _, _| -> Result<OfficialReply, DbError> {
                    Err(DbError::Internal(
                        "discarded stream must not execute an actor command".to_owned(),
                    ))
                },
            )
            .expect("actor thread starts for stream-drop test"),
        );
        let stream = OfficialOracleRowStream {
            actor: Arc::clone(&actor),
            columns: Vec::new(),
            wire_limits: Arc::new(Mutex::new(OfficialWireLimits::default())),
            recovered: false,
        };

        drop(stream);
        actor.join_for_test();

        assert!(actor.is_quarantined_for_test());
        assert!(matches!(
            block_on_backend(async {
                let cx = Cx::current().expect("test runtime installs a current Cx");
                actor
                    .call_with_deadline(&cx, None, OfficialCommand::Ping { timeout: None })
                    .await
            }),
            Err(DbError::Quarantined {
                outcome: QuarantineOutcome::UnknownDiscarded,
                ..
            })
        ));
    }

    #[test]
    fn official_close_is_terminal_and_idempotent() {
        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let actor_close_calls = Arc::clone(&close_calls);
        let actor = Arc::new(
            BlockingConnectionActor::spawn(
                OfficialActorResource::default,
                move |_, command, _| -> Result<OfficialReply, DbError> {
                    assert!(matches!(command, OfficialCommand::Close { .. }));
                    actor_close_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(OfficialReply::Unit)
                },
            )
            .expect("actor thread starts for explicit-close test"),
        );
        let connection = OfficialOracleConnection {
            options: OracleConnectOptions::default(),
            actor: Arc::clone(&actor),
            wire_limits: Arc::new(Mutex::new(OfficialWireLimits::default())),
            closed: AtomicBool::new(false),
            policy_observation_pool: crate::pool::PolicyObservationSource::default(),
        };

        let first = block_on_backend(async {
            let cx = Cx::current().expect("test runtime installs a current Cx");
            connection.close(&cx).await
        });
        assert!(matches!(first, Ok(())));
        actor.join_for_test();
        assert!(actor.is_closed_for_test());

        let second = block_on_backend(async {
            let cx = Cx::current().expect("test runtime installs a current Cx");
            connection.close(&cx).await
        });
        assert!(matches!(second, Ok(())));
        assert_eq!(close_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_official_connect_discards_actor_and_refuses_reuse() {
        struct Resource(Arc<std::sync::atomic::AtomicUsize>);

        impl Drop for Resource {
            fn drop(&mut self) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let resource_dropped = Arc::clone(&dropped);
        let actor = Arc::new(
            BlockingConnectionActor::spawn(
                move || Resource(resource_dropped),
                |_, command, _| -> Result<OfficialReply, DbError> {
                    assert!(matches!(command, OfficialCommand::Connect { .. }));
                    Err(DbError::Connect(
                        "official Oracle driver operation failed".to_owned(),
                    ))
                },
            )
            .expect("actor thread starts for failed-connect test"),
        );

        let result = block_on_backend(async {
            let cx = Cx::current().expect("test runtime installs a current Cx");
            let result = actor
                .call_with_deadline(
                    &cx,
                    None,
                    OfficialCommand::Connect {
                        options: Box::new(OracleConnectOptions::default()),
                        timeout: None,
                    },
                )
                .await;
            if result.is_err() {
                OfficialOracleConnection::discard_failed_connect(&actor);
            }
            result
        });

        assert!(matches!(result, Err(DbError::Connect(_))));
        actor.join_for_test();
        assert!(actor.is_quarantined_for_test());
        assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(matches!(
            block_on_backend(async {
                let cx = Cx::current().expect("test runtime installs a current Cx");
                actor
                    .call_with_deadline(&cx, None, OfficialCommand::Ping { timeout: None })
                    .await
            }),
            Err(DbError::Quarantined {
                outcome: QuarantineOutcome::UnknownDiscarded,
                ..
            })
        ));
    }

    #[test]
    fn actor_admission_tightens_never_expands_driver_timeout() {
        let command = OfficialCommand::Ping {
            timeout: Some(Duration::from_secs(5)),
        };
        assert_eq!(
            command
                .tighten_for_actor_admission(Some(Duration::from_millis(25)))
                .timeout(),
            Some(Duration::from_millis(25))
        );

        let command = OfficialCommand::Ping { timeout: None };
        assert_eq!(
            command
                .tighten_for_actor_admission(Some(Duration::from_millis(25)))
                .timeout(),
            Some(Duration::from_millis(25))
        );
    }

    #[test]
    fn number_38_digits_stays_an_exact_decimal_string() {
        let decimal = "12345678901234567890123456789012345678";
        let driver_number = oracledb::OracleNumber::from_str(decimal)
            .expect("the official driver accepts a 38-digit Oracle NUMBER");

        let cell = number_cell(Some(driver_number), "NUMBER");

        assert_eq!(cell.oracle_type, "NUMBER");
        assert_eq!(cell.value.as_deref(), Some(decimal));
        assert!(cell.bytes.is_none());
    }

    #[test]
    fn timestamp_tz_bind_refuses_official_driver_offset_loss() {
        let bind = OracleBind::TimestampTz {
            year: 2026,
            month: 9,
            day: 16,
            hour: 12,
            minute: 34,
            second: 56,
            nanosecond: 0,
            offset_minutes: -330,
        };

        assert!(matches!(
            OfficialBind::from_oracle_bind(&bind),
            Err(DbError::UnsupportedFeature(message)) if message.contains("without losing its UTC offset")
        ));
    }

    #[test]
    fn timestamp_projection_obeys_column_timezone_metadata() {
        let date = oracledb::OracleTimestamp::new_timestamp(2026, 6, 1, 12, 0, 0, 0);
        assert_eq!(
            format_official_timestamp_for_type(&date, "DB_TYPE_DATE").expect("valid DATE"),
            "2026-06-01T12:00:00"
        );
        assert_eq!(
            serialize_cell(
                &OracleCell::new(
                    "DATE",
                    Some(
                        format_official_timestamp_for_type(&date, "DB_TYPE_DATE")
                            .expect("valid DATE")
                    ),
                ),
                &SerializeOptions::default(),
            ),
            json!("2026-06-01T12:00:00")
        );

        let plain_timestamp =
            oracledb::OracleTimestamp::new_timestamp(2026, 6, 1, 12, 0, 0, 123_456_789);
        assert_eq!(
            format_official_timestamp_for_type(&plain_timestamp, "DB_TYPE_TIMESTAMP")
                .expect("valid TIMESTAMP"),
            "2026-06-01T12:00:00.123456789"
        );
        assert_eq!(
            serialize_cell(
                &OracleCell::new(
                    "TIMESTAMP",
                    Some(
                        format_official_timestamp_for_type(&plain_timestamp, "DB_TYPE_TIMESTAMP")
                            .expect("valid TIMESTAMP")
                    ),
                ),
                &SerializeOptions::default(),
            ),
            json!("2026-06-01T12:00:00.123456789")
        );

        let fractional_timestamp =
            oracledb::OracleTimestamp::new_timestamp(2026, 6, 1, 12, 0, 0, 120_000_000);
        assert_eq!(
            format_official_timestamp_for_type(&fractional_timestamp, "DB_TYPE_TIMESTAMP")
                .expect("valid TIMESTAMP"),
            "2026-06-01T12:00:00.120000000"
        );
    }

    #[test]
    fn timestamp_tz_projection_preserves_utc_components_without_inventing_offsets() {
        for (label, (year, month, day, hour, minute, second, nanos), expected) in [
            (
                "free23 +05:45",
                (2020, 2, 29, 17, 45, 0, 0),
                "2020-02-29T17:45:00Z",
            ),
            (
                "leap-day -09:30",
                (2020, 3, 1, 8, 15, 0, 0),
                "2020-03-01T08:15:00Z",
            ),
            ("UTC", (2020, 2, 29, 23, 59, 0, 0), "2020-02-29T23:59:00Z"),
            (
                "+14:00 next day",
                (2020, 2, 29, 17, 0, 0, 0),
                "2020-02-29T17:00:00Z",
            ),
            (
                "negative minute only",
                (2026, 9, 16, 12, 34, 56, 123_456_789),
                "2026-09-16T12:34:56.123456789Z",
            ),
            (
                "positive minute only",
                (2026, 9, 16, 12, 34, 56, 123_456_789),
                "2026-09-16T12:34:56.123456789Z",
            ),
            (
                "America/New_York before DST",
                (2020, 3, 8, 6, 59, 0, 0),
                "2020-03-08T06:59:00Z",
            ),
            (
                "America/New_York after DST",
                (2020, 3, 8, 7, 1, 0, 0),
                "2020-03-08T07:01:00Z",
            ),
            (
                "negative fraction",
                (2026, 9, 16, 12, 34, 56, 123_456_789),
                "2026-09-16T12:34:56.123456789Z",
            ),
        ] {
            let timestamp = oracledb::OracleTimestamp::new_utc_timestamp(
                year, month, day, hour, minute, second, nanos,
            );
            assert_eq!(
                format_official_timestamp_for_type(&timestamp, "DB_TYPE_TIMESTAMP_TZ")
                    .expect("valid TSTZ"),
                expected,
                "{label}"
            );
        }
        let naive = oracledb::OracleTimestamp::new_timestamp(2026, 9, 16, 12, 34, 56, 0);
        assert!(matches!(
            format_official_timestamp_for_type(&naive, "DB_TYPE_TIMESTAMP_TZ"),
            Err(DbError::Query(_))
        ));
        for invalid in [
            oracledb::OracleTimestamp::new_utc_timestamp(2026, 13, 1, 12, 0, 0, 0),
            oracledb::OracleTimestamp::new_utc_timestamp(2026, 2, 30, 12, 0, 0, 0),
            oracledb::OracleTimestamp::new_utc_timestamp(2026, 9, 16, 24, 0, 0, 0),
        ] {
            assert!(matches!(
                format_official_timestamp_for_type(&invalid, "DB_TYPE_TIMESTAMP_TZ"),
                Err(DbError::Query(_))
            ));
        }
    }

    #[test]
    fn vector_projection_matches_dense_and_sparse_structured_contract() {
        let dense = vector_cell(
            Some(oracledb::Vector::Dense(oracledb::VectorData::Float32(
                vec![1.25, -2.5],
            ))),
            "VECTOR",
        );
        assert_eq!(dense.oracle_type, "VECTOR");
        assert_eq!(
            dense.structured,
            Some(json!({
                "kind": "vector",
                "storage": "dense",
                "format": "float32",
                "values": [1.25, -2.5],
            }))
        );

        let sparse = vector_cell(
            Some(oracledb::Vector::Sparse(oracledb::SparseVector::new(
                1_000,
                vec![0, 500, 999],
                oracledb::VectorData::Float64(vec![1.5, 2.5, 3.5]),
            ))),
            "VECTOR",
        );
        assert_eq!(sparse.oracle_type, "VECTOR");
        assert_eq!(
            sparse.structured,
            Some(json!({
                "kind": "vector",
                "storage": "sparse",
                "format": "float64",
                "num_dimensions": 1_000,
                "indices": [0, 500, 999],
                "values": [1.5, 2.5, 3.5],
            }))
        );
    }

    #[test]
    fn iam_and_external_auth_are_refused_before_driver_connect() {
        let options = OracleConnectOptions {
            use_iam_token: true,
            ..OracleConnectOptions::default()
        };
        assert!(matches!(
            crate::connection::validate_official_connect_options(&options),
            Err(DbError::UnsupportedAuth(_))
        ));

        let options = OracleConnectOptions {
            external_auth: true,
            ..OracleConnectOptions::default()
        };
        assert!(matches!(
            crate::connection::validate_official_connect_options(&options),
            Err(DbError::UnsupportedAuth(_))
        ));
    }

    #[test]
    fn timeout_error_is_cancelled_and_therefore_quarantined_by_the_actor() {
        assert!(DbError::Cancelled("timeout".to_owned()).is_uncertain_session_state());
    }
}
