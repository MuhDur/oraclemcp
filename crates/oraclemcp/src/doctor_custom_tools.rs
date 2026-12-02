//! Share definition admission with startup, then explain each rejected entry.

use super::*;
use oraclemcp_core::custom_tools::{SignedPackageDefinition, prepare_package_definition};
use oraclemcp_core::{LoadError, LoadedTool};

/// A malformed sibling makes the whole file unavailable. Use the same parser
/// on individual tables only to explain the rejection, never to load a subset.
pub(super) fn invalid_file(source: &str, label: &str, error: &LoadError) -> Vec<CustomToolFinding> {
    let document = source.parse::<toml_edit::DocumentMut>().ok();
    let Some(tables) = document
        .as_ref()
        .and_then(|d| d.get("tool"))
        .and_then(|t| t.as_array_of_tables())
    else {
        return vec![CustomToolFinding::new(
            label,
            CustomToolReason::from_load(error),
        )];
    };
    let mut findings = Vec::new();
    for table in tables {
        let name = table
            .get("name")
            .and_then(|n| n.as_str())
            .filter(|n| !n.is_empty())
            .unwrap_or(label);
        let mut single = toml_edit::ArrayOfTables::new();
        single.push(table.clone());
        let mut file = toml_edit::DocumentMut::new();
        file["tool"] = toml_edit::Item::ArrayOfTables(single);
        let reason = match parse_tools_file(&file.to_string()) {
            Ok(_) => CustomToolReason::CatalogRejected,
            Err(error) => CustomToolReason::from_load(&error),
        };
        findings.push(CustomToolFinding::new(name, reason));
    }
    if findings.is_empty()
        || findings
            .iter()
            .all(|finding| finding.reason == CustomToolReason::CatalogRejected)
    {
        findings.push(CustomToolFinding::new(
            label,
            CustomToolReason::from_load(error),
        ));
    }
    findings
}

pub(super) enum Prepared {
    Inline(LoadedTool),
    Package(SignedPackageDefinition),
}

pub(super) enum DefinitionFailure {
    Key(&'static str),
    UnsignedWriteWithoutKey,
    Load {
        error: LoadError,
        mandatory: bool,
        write: bool,
    },
}

impl std::fmt::Display for DefinitionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsignedWriteWithoutKey => write!(
                f,
                "{CUSTOM_TOOLS_HMAC_KEY_ENV} is required for write custom-tool definitions"
            ),
            Self::Key(policy) => write!(f, "{CUSTOM_TOOLS_HMAC_KEY_ENV} is required {policy}"),
            Self::Load { error, .. } => error.fmt(f),
        }
    }
}

impl DefinitionFailure {
    pub(super) fn into_startup_error(self) -> ErrorEnvelope {
        match self {
            Self::Load { error, .. } => {
                custom_tool_error(format!("failed to load custom tools: {error}"))
            }
            other => custom_tool_error(other.to_string()),
        }
    }

    pub(super) fn is_fatal(&self) -> bool {
        match self {
            Self::Key(_) | Self::UnsignedWriteWithoutKey => true,
            Self::Load {
                error, mandatory, ..
            } => *mandatory || custom_tool_load_error_is_security_invariant(error),
        }
    }

    fn reason(&self) -> CustomToolReason {
        match self {
            Self::Key(_) => CustomToolReason::VerificationKeyUnavailable,
            Self::UnsignedWriteWithoutKey => CustomToolReason::UnsignedWrite,
            Self::Load {
                error: LoadError::SignatureRequired { .. },
                write: true,
                ..
            } => CustomToolReason::UnsignedWrite,
            Self::Load { error, .. } => CustomToolReason::from_load(error),
        }
    }
}

pub(super) fn prepare_definition(
    def: &CustomToolDef,
    key: Option<&HmacSha256Key>,
    required: bool,
    max_level: OperatingLevel,
    classifier: &Classifier,
) -> Result<Prepared, DefinitionFailure> {
    let load = |error| DefinitionFailure::Load {
        error,
        mandatory: false,
        write: false,
    };
    if def.routine.is_some() {
        let key = key.ok_or(DefinitionFailure::Key(
            "for signed package-call definitions",
        ))?;
        return prepare_package_definition(def, key)
            .map(Prepared::Package)
            .map_err(|error| DefinitionFailure::Load {
                error,
                mandatory: true,
                write: false,
            });
    }
    if required || def.signature.is_some() {
        let key = key.ok_or(DefinitionFailure::Key(
            "when this profile requires signed custom tools",
        ))?;
        enforce_signature(def, key, required).map_err(|error| {
            let write = matches!(error, LoadError::SignatureRequired { .. })
                && classify_at_load(def, classifier, OperatingLevel::Admin)
                    .is_ok_and(|tool| tool.required_level > OperatingLevel::ReadOnly);
            DefinitionFailure::Load {
                error,
                mandatory: true,
                write,
            }
        })?;
    }
    let tool = classify_at_load(def, classifier, max_level).map_err(load)?;
    if tool.required_level > OperatingLevel::ReadOnly {
        let key = key.ok_or(DefinitionFailure::UnsignedWriteWithoutKey)?;
        enforce_signature(def, key, true).map_err(|error| DefinitionFailure::Load {
            error,
            mandatory: true,
            write: true,
        })?;
    }
    Ok(Prepared::Inline(tool))
}

pub(super) fn inspect(
    profile: Option<&str>,
    online: bool,
    profile_ctx: &mut DoctorProfileContext,
) -> Vec<CustomToolFinding> {
    let Some(dir) = custom_tools_dir() else {
        return Vec::new();
    };
    let Ok(definitions) = read_custom_tool_defs_with_policy(&dir, false) else {
        return vec![CustomToolFinding::new(
            "tools.d",
            CustomToolReason::DirectoryUnreadable,
        )];
    };
    let config = OracleMcpConfig::load(None);
    let selected =
        match config
            .as_ref()
            .ok()
            .and_then(|cfg| selected_config_profile(cfg, profile).ok())
        {
            Some(profile) => profile,
            None => {
                let mut findings = definitions.findings;
                findings.extend(definitions.defs.into_iter().map(|def| {
                    CustomToolFinding::new(def.name, CustomToolReason::ProfileUnavailable)
                }));
                return findings;
            }
        };
    let level = selected.map(|p| oraclemcp_core::session_level_state(p, false));
    let ceiling = level.as_ref().map_or(
        OperatingLevel::ReadOnly,
        SessionLevelState::effective_ceiling,
    );
    let required = selected.is_some_and(|p| p.require_signed_tools());
    let key = std::env::var(CUSTOM_TOOLS_HMAC_KEY_ENV).ok();
    let (mut findings, pending) =
        inspect_definitions(definitions, key.as_deref(), required, ceiling);
    if pending.is_empty() {
        return findings;
    }
    let masked = selected.map(result_masking_policy_from_profile).transpose();
    let strict = selected.is_some_and(|p| p.require_security_feature_evidence());
    let reason = match (online, profile_ctx.conn.as_deref(), masked) {
        (true, Some(conn), Ok(policy)) => {
            let definitions = &pending;
            let timeout = profile_ctx.call_timeout;
            let result = block_on_connect(|cx| async move {
                OracleDispatcher::diagnose_packages(
                    &cx,
                    conn,
                    definitions,
                    ceiling,
                    policy.flatten().is_some(),
                    strict,
                    timeout,
                )
                .await
            });
            match result {
                Ok(activation) => {
                    findings.extend(activation);
                    None
                }
                Err(_) => {
                    // A failure to install or restore connection limits leaves
                    // this session unsuitable for subsequent online checks.
                    if let Some(conn) = profile_ctx.conn.take() {
                        let _ = block_on_connect(|cx| async move { conn.close(&cx).await });
                    }
                    profile_ctx.connection_error =
                        Some("Package diagnostic connection limits were unavailable.".into());
                    Some(CustomToolReason::ConnectionUnavailable)
                }
            }
        }
        (_, _, Err(_)) => Some(CustomToolReason::ClosureUnproven),
        (true, None, _) => Some(CustomToolReason::ConnectionUnavailable),
        _ => Some(CustomToolReason::ActivationPending),
    };
    if let Some(reason) = reason {
        findings.extend(
            pending
                .iter()
                .map(|s| CustomToolFinding::new(&s.definition().name, reason.clone())),
        );
    }
    let observations = package_observations(
        config.as_ref().ok(),
        selected.map(|p| p.name.as_str()),
        online,
        &pending,
    );
    findings.extend(observations);
    findings
}

fn inspect_definitions(
    definitions: CustomToolDefinitions,
    key: Option<&str>,
    required: bool,
    ceiling: OperatingLevel,
) -> (Vec<CustomToolFinding>, Vec<SignedPackageDefinition>) {
    let CustomToolDefinitions {
        defs, mut findings, ..
    } = definitions;
    let key = key
        .map(|s| HmacSha256Key::new(s.as_bytes().to_vec()))
        .transpose();
    let mut names = std::collections::HashMap::new();
    for def in &defs {
        *names.entry(def.name.as_str()).or_insert(0usize) += 1;
    }
    let reserved = reserved_custom_tool_names();
    let classifier = Classifier::engine_free_baseline(ClassifierConfig::new());
    let mut pending = Vec::new();
    let mut accepted = Vec::new();
    let mut fatal = false;
    for def in &defs {
        let name = &def.name;
        if names[name.as_str()] > 1 || reserved.contains(name) {
            findings.push(CustomToolFinding::new(
                name,
                CustomToolReason::CatalogNameConflict,
            ));
            fatal = true;
            continue;
        }
        let Ok(key) = &key else {
            findings.push(CustomToolFinding::new(
                name,
                CustomToolReason::VerificationKeyUnavailable,
            ));
            fatal = true;
            continue;
        };
        match prepare_definition(def, key.as_ref(), required, ceiling, &classifier) {
            Ok(tool) => {
                accepted.push(name);
                if let Prepared::Package(signed) = tool {
                    pending.push(signed);
                }
            }
            Err(error) => {
                findings.push(CustomToolFinding::new(name, error.reason()));
                fatal |= error.is_fatal();
            }
        }
    }
    if fatal {
        findings.extend(
            accepted
                .into_iter()
                .map(|name| CustomToolFinding::new(name, CustomToolReason::CatalogRejected)),
        );
        pending.clear();
    }
    (findings, pending)
}

type Quarantines =
    std::collections::BTreeMap<String, Option<oraclemcp_error::CustomToolQuarantine>>;

fn package_observations(
    config: Option<&OracleMcpConfig>,
    profile: Option<&str>,
    online: bool,
    pending: &[SignedPackageDefinition],
) -> Vec<CustomToolFinding> {
    let current = online
        .then(|| {
            let explicit = std::env::var("ORACLEMCP_DOCTOR_MCP_URL").ok();
            let url = match &explicit {
                Some(url) => url.clone(),
                None => {
                    let listener = resolve_dashboard_listener(None, DEFAULT_DASHBOARD_URL);
                    if listener.source != "service-instance" {
                        return None;
                    }
                    format!(
                        "{}/mcp",
                        listener
                            .base_url
                            .replace("://0.0.0.0:", "://127.0.0.1:")
                            .replace("://[::]:", "://[::1]:")
                    )
                }
            };
            let parsed = asupersync::http::h1::ParsedUrl::parse(&url).ok()?;
            let host = parsed.host.trim_matches(['[', ']']);
            if parsed.path != "/mcp"
                || (parsed.scheme == asupersync::http::h1::Scheme::Http
                    && host != "localhost"
                    && !host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback()))
            {
                return None;
            }
            // Credentials only go to the operator-selected audience.
            let bearer = explicit.and_then(|_| std::env::var("ORACLEMCP_DOCTOR_BEARER").ok());
            block_on_connect(|cx| async move {
                live_quarantines(&cx, &url, bearer.as_deref(), profile).await
            })
        })
        .flatten();
    let path = config
        .and_then(|cfg| cfg.audit.path.clone())
        .unwrap_or_else(default_audit_path);
    let history = recorded_quarantines(&path, pending);
    let mut findings = Vec::new();
    if history.is_err() {
        findings.push(CustomToolFinding::new(
            "tools.d",
            CustomToolReason::AuditHistoryUnavailable,
        ));
    }
    for signed in pending {
        let name = &signed.definition().name;
        match current.as_ref().and_then(|state| state.get(name)) {
            Some(Some(detail)) => findings.push(CustomToolFinding::new(
                name,
                CustomToolReason::Quarantined {
                    quarantine: *detail,
                },
            )),
            Some(None) => {}
            None => findings.push(CustomToolFinding::new(
                name,
                CustomToolReason::QuarantineUnknown { online },
            )),
        }
        if let Some((seq, detail)) = history.as_ref().ok().and_then(|records| records.get(name)) {
            findings.push(CustomToolFinding::new(
                name,
                CustomToolReason::LastRecordedQuarantine {
                    audit_seq: *seq,
                    quarantine: *detail,
                },
            ));
        }
    }
    findings
}

async fn live_quarantines(
    cx: &Cx,
    url: &str,
    bearer: Option<&str>,
    profile: Option<&str>,
) -> Option<Quarantines> {
    use asupersync::http::h1::{HttpClient, RedirectPolicy};
    use serde_json::json;
    let client = HttpClient::builder()
        .no_proxy()
        .redirect_policy(RedirectPolicy::None)
        .request_timeout(std::time::Duration::from_secs(5))
        .max_body_size(1024 * 1024)
        .build();
    let request = |delete: bool, session: Option<&str>, version: &str| {
        let mut request = if delete {
            client.delete(url)
        } else {
            client.post(url)
        }
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", version);
        if let Some(token) = bearer {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        if let Some(id) = session {
            request = request.header("Mcp-Session-Id", id);
        }
        request
    };
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": oraclemcp_core::PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "oraclemcp-doctor", "version": env!("CARGO_PKG_VERSION")}
        }
    });
    let initialized = request(false, None, oraclemcp_core::PROTOCOL_VERSION)
        .json(&init)
        .ok()?
        .send(cx)
        .await
        .ok()?;
    if !initialized.is_success() {
        return None;
    }
    let session = initialized.header_value("mcp-session-id");
    let payload = rpc_response(&initialized, 1);
    let version = payload
        .as_ref()
        .and_then(|v| v["result"]["protocolVersion"].as_str())
        .filter(|v| oraclemcp_core::SUPPORTED_PROTOCOL_VERSIONS.contains(v));
    let result = async {
        let version = version?;
        let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let ready = request(false, session, version)
            .json(&ready)
            .ok()?
            .send(cx)
            .await
            .ok()?;
        if !ready.is_success() {
            return None;
        }
        let call = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": oraclemcp_core::CAPABILITIES_TOOL,
                "arguments": {"detail_level": "compact"}
            }
        });
        let response = request(false, session, version)
            .json(&call)
            .ok()?
            .send(cx)
            .await
            .ok()?;
        if !response.is_success() {
            return None;
        }
        let payload = rpc_response(&response, 2)?;
        let caps = &payload["result"]["structuredContent"];
        if caps["server_name"] != "oraclemcp" || caps["connection"]["profile"].as_str() != profile {
            return None;
        }
        serde_json::from_value(caps.get("package_quarantines")?.clone()).ok()
    }
    .await;
    if session.is_some() {
        let _ = request(
            true,
            session,
            version.unwrap_or(oraclemcp_core::PROTOCOL_VERSION),
        )
        .send(cx)
        .await;
    }
    result
}

/// Stateful HTTP frames one compact JSON object per SSE data line, including
/// notifications and cursor markers. Only the matching RPC result is evidence.
fn rpc_response(response: &asupersync::http::h1::Response, id: u64) -> Option<serde_json::Value> {
    let matches = |frame: &serde_json::Value| {
        frame["jsonrpc"] == "2.0" && frame["id"] == id && frame.get("result").is_some()
    };
    let media = response
        .header_value("content-type")?
        .split(';')
        .next()?
        .trim();
    if media.eq_ignore_ascii_case("application/json") {
        return response.json().ok().filter(matches);
    }
    if !media.eq_ignore_ascii_case("text/event-stream") {
        return None;
    }
    std::str::from_utf8(&response.body)
        .ok()?
        .lines()
        .filter_map(|line| serde_json::from_str(line.strip_prefix("data:")?.trim_start()).ok())
        .find(matches)
}

/// A recorded event is historical even when its signed closure still matches.
/// Scan once, bounded in memory, by the name and pin authenticated in the definition.
fn recorded_quarantines(
    path: &Path,
    pending: &[SignedPackageDefinition],
) -> io::Result<std::collections::BTreeMap<String, (u64, oraclemcp_error::CustomToolQuarantine)>> {
    use std::io::{BufRead, BufReader};
    let mut last = std::collections::BTreeMap::new();
    let input = match open_audit_verification_file(path) {
        Ok(input) => input,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(last),
        Err(e) => return Err(e),
    };
    let expected: std::collections::HashMap<_, _> = pending
        .iter()
        .filter_map(|s| {
            let def = s.definition();
            Some((def.name.as_str(), def.closure_sha256.as_deref()?))
        })
        .collect();
    // Only read the bytes present when the ledger was opened. A busy service may append concurrently.
    let metadata = input.file.metadata()?;
    let mut reader = BufReader::new(input.file.take(metadata.len()));
    let mut line = Vec::new();
    loop {
        line.clear();
        let bytes = reader
            .by_ref()
            .take(1024 * 1024 + 1)
            .read_until(b'\n', &mut line)?;
        if bytes == 0 {
            break;
        }
        if bytes > 1024 * 1024 {
            return Err(io::Error::other("audit record exceeded its size bound"));
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let record: oraclemcp_audit::AuditRecord = serde_json::from_slice(&line)?;
        if record.schema_version >= 15
            && record.tool == "custom_tool_quarantine"
            && let Some(tool) = record.db_evidence.and_then(|e| e.custom_tool)
            && expected.get(tool.name.as_str()) == Some(&tool.closure_sha256.as_str())
            && let Some(reason) = tool.quarantine
        {
            last.insert(tool.name, (record.seq, reason));
        }
    }
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &str = "workshop-example-signing-key-00000001";

    #[test]
    fn doctor_reads_matching_profile_quarantine_over_both_http_modes() {
        use oraclemcp_error::{ClosureComponent, ClosureDriftReason, CustomToolQuarantine};
        struct NoCalls;
        impl ToolDispatch for NoCalls {
            fn dispatch<'a>(
                &'a self,
                _: &'a Cx,
                _: DispatchContext<'a>,
                _: &'a str,
                _: serde_json::Value,
            ) -> DispatchFuture<'a> {
                panic!("doctor may call only server-direct capabilities");
            }
        }
        let gates = Quarantines::from([
            ("app_none".into(), None),
            (
                "app_changed".into(),
                Some(CustomToolQuarantine {
                    reason: ClosureDriftReason::Stale,
                    component: ClosureComponent::Member,
                }),
            ),
        ]);
        for stateful in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/mcp", listener.local_addr().unwrap());
            let mut caps = CapabilitiesReport::new(
                "test",
                vec![],
                OperatingLevel::ReadOnly,
                FeatureTiers {
                    live_db: false,
                    engine: true,
                    http_transport: true,
                },
            );
            caps.connection.profile = Some("workshop".into());
            caps.package_quarantines = Some(gates.clone());
            let server = OracleMcpServer::new(
                "test",
                oraclemcp_core::ToolRegistry::new(),
                caps,
                Arc::new(NoCalls),
            );
            let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop = shutdown.clone();
            let host = std::thread::spawn(move || {
                let config = oraclemcp_core::HttpTransportConfig {
                    stateful,
                    session_store: stateful.then(Default::default),
                    result_store: stateful.then(Default::default),
                    ..Default::default()
                };
                oraclemcp_core::serve_http_until(listener, server, &config, stop).unwrap();
            });
            let observe = |name| {
                block_on_connect(|cx| {
                    let url = &url;
                    async move { live_quarantines(&cx, url, None, Some(name)).await }
                })
            };
            let found = observe("workshop");
            let other = observe("unrelated");
            shutdown.store(true, Ordering::SeqCst);
            host.join().unwrap();
            assert_eq!(found, Some(gates.clone()), "stateful={stateful}");
            assert_eq!(other, None, "response from a different profile");
        }
    }

    #[test]
    fn tools_d_examples_parse_and_sign() {
        let docs = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/configuration.md"),
        )
        .unwrap();
        let section = docs
            .split_once("## Signed package tools in tools.d")
            .unwrap()
            .1
            .split("\n## ")
            .next()
            .unwrap();
        let definitions = section
            .split_once("```toml\n")
            .unwrap()
            .1
            .split_once("\n```")
            .unwrap()
            .0;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("workshop.toml");
        std::fs::write(&path, definitions).unwrap();
        custom_tool_signatures_with_key_and_write(&path, None, KEY, true).unwrap();
        let catalog = load_custom_catalog_from_sources(
            Some(dir.path()),
            Some(KEY),
            true,
            OperatingLevel::Ddl,
        )
        .unwrap();
        assert_eq!(
            catalog.len(),
            0,
            "offline loading cannot activate a package"
        );
        let expected = [
            ("workshop_read", "READ_ENTRY", 1),
            ("workshop_add", "ADD_ENTRY", 2),
            ("workshop_archive", "MAKE_ARCHIVE", 3),
            ("workshop_finish", "FINISH_BATCH", 4),
            ("workshop_note", "INDEPENDENT_NOTE", 5),
            ("workshop_query", "VARIABLE_QUERY", 6),
        ];
        assert_eq!(catalog.pending().len(), expected.len());
        let signed: Vec<_> = catalog.pending().iter().map(|s| s.definition()).collect();
        for (def, (name, member, id)) in signed.iter().zip(expected) {
            let routine = def.routine.as_ref().unwrap();
            assert_eq!(def.name, name);
            assert_eq!(
                (
                    &*routine.owner,
                    &*routine.package,
                    &*routine.member,
                    routine.subprogram_id
                ),
                ("WORKSHOP", "DEMO_API", member, id)
            );
        }
        let input =
            oraclemcp_core::bind_params(signed[1], &serde_json::json!({"entry_id": 41})).unwrap();
        assert_eq!(input.len(), 1);
        assert!(signed[0].output.scalar);
        let (findings, pending) = inspect_definitions(
            read_custom_tool_defs_with_policy(dir.path(), true).unwrap(),
            Some(KEY),
            true,
            OperatingLevel::Ddl,
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(pending.len(), 6);
        let tampered = std::fs::read_to_string(&path)
            .unwrap()
            .replace("FINISH_BATCH", "FINISH_OTHER");
        std::fs::write(&path, tampered).unwrap();
        assert!(
            load_custom_catalog_from_sources(
                Some(dir.path()),
                Some(KEY),
                true,
                OperatingLevel::Ddl
            )
            .is_err()
        );
    }

    #[test]
    fn doctor_reports_each_custom_tool_load_failure_and_rejected_siblings() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("unsigned.toml"),
            "[[tool]]\nname='app_write'\ndescription='write'\nsql='UPDATE APP.T SET C=2'\n[[tool]]\nname='app_read'\ndescription='read'\nsql='SELECT 1 FROM dual'").unwrap();
        std::fs::write(dir.path().join("tampered.toml"), "[[tool]]\nname='app_bad'\ndescription='read'\nsql='SELECT 1 FROM dual'\nsignature='incorrect'").unwrap();
        std::fs::write(dir.path().join("broken.toml"), "[not toml").unwrap();
        std::fs::write(dir.path().join("siblings.toml"), "[[tool]]\nname='app_sibling'\ndescription='valid within rejected file'\nsql='select 1 from dual'\n[[tool]]\nname='app_incomplete'\ndescription='missing body'").unwrap();
        let inspect = |ceiling| {
            inspect_definitions(
                read_custom_tool_defs_with_policy(dir.path(), false).unwrap(),
                Some(KEY),
                false,
                ceiling,
            )
            .0
        };
        let reasons = inspect(OperatingLevel::ReadWrite);
        for (name, reason) in [
            ("broken.toml", CustomToolReason::MalformedFile),
            ("app_write", CustomToolReason::UnsignedWrite),
            ("app_bad", CustomToolReason::BadSignature),
            ("app_sibling", CustomToolReason::CatalogRejected),
            ("app_incomplete", CustomToolReason::InvalidDefinition),
            ("app_read", CustomToolReason::CatalogRejected),
        ] {
            assert!(
                reasons.contains(&CustomToolFinding::new(name, reason)),
                "{reasons:?}"
            );
        }
        assert!(
            inspect(OperatingLevel::ReadOnly).contains(&CustomToolFinding::new(
                "app_write",
                CustomToolReason::AboveMaxLevel
            ))
        );
    }

    #[test]
    fn quarantine_history_is_separate_and_matches_the_signed_name_and_pin() {
        use oraclemcp_error::{ClosureComponent, ClosureDriftReason, CustomToolQuarantine};
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("local.toml");
        let pin = "a".repeat(64);
        std::fs::write(&file,format!("[[tool]]\nname='workshop_demo'\ndescription='demo'\nclosure_sha256='{pin}'\nroutine={{owner='APP',package='DEMO',member='P',subprogram_id=1}}")).unwrap();
        custom_tool_signatures_with_key_and_write(&file, None, KEY, true).unwrap();
        let catalog = load_custom_catalog_from_sources(
            Some(dir.path()),
            Some(KEY),
            true,
            OperatingLevel::Ddl,
        )
        .unwrap();
        let audit_dir = dir.path().join("audit");
        #[cfg(windows)]
        oraclemcp_audit::create_windows_private_audit_directory(&audit_dir).unwrap();
        #[cfg(not(windows))]
        std::fs::create_dir(&audit_dir).unwrap();
        let path = audit_dir.join("audit.jsonl");
        let auditor = Auditor::new(
            Box::new(FileAuditSink::open(&path).unwrap()),
            SigningKey::new("local", vec![42; 32]).unwrap(),
        );
        let detail = |component| CustomToolQuarantine {
            reason: ClosureDriftReason::Stale,
            component,
        };
        for (name, hash, component) in [
            ("workshop_demo", pin.clone(), ClosureComponent::Member),
            ("workshop_demo", pin.clone(), ClosureComponent::Dependency),
            ("workshop_demo", "b".repeat(64), ClosureComponent::Trigger),
            ("workshop_other", pin, ClosureComponent::Catalog),
        ] {
            let draft = AuditEntryDraft {
                subject: AuditSubject::new("profile", "workshop"),
                cancel: None,
                result_masking: None,
                rows_affected: None,
                sql: String::new(),
                danger_level: "GUARDED".into(),
                tool: "custom_tool_quarantine".into(),
                decision: AuditDecision::Blocked,
                outcome: AuditOutcome::Failed,
                db_evidence: Some(oraclemcp_audit::DbEvidence {
                    custom_tool: Some(oraclemcp_audit::AuditCustomTool {
                        name: name.into(),
                        closure_sha256: hash,
                        quarantine: Some(detail(component)),
                    }),
                    ..Default::default()
                }),
            };
            auditor
                .append(&draft, "2026-01-01T00:00:00Z".into(), true)
                .unwrap();
        }
        drop(auditor);
        let mut config = OracleMcpConfig::default();
        config.audit.path = Some(path.clone());
        let found = package_observations(Some(&config), Some("workshop"), false, catalog.pending());
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(
            found[0].reason,
            CustomToolReason::QuarantineUnknown { online: false }
        );
        assert!(
            matches!(found[1].reason,CustomToolReason::LastRecordedQuarantine {quarantine,audit_seq:2} if quarantine==detail(ClosureComponent::Dependency)),
            "{found:?}"
        );
        std::fs::write(&path, "incomplete audit line").unwrap();
        assert!(recorded_quarantines(&path, catalog.pending()).is_err());
    }
}
