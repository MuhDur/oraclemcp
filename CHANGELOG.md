# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned release: 0.12.0

- **Reviewed breaking API changes against v0.11.0 (0.x minor release; SemVer
  release type `major`).** `oraclemcp-error` adds
  `ErrorEnvelope.statement_outcome` and `ErrorClass::SnapshotTooOld`, shifting
  the implicit discriminants of `ErrorClass` and `ReasonCategory`. The wire
  representation remains the explicit SCREAMING_SNAKE_CASE string.
- `oraclemcp-guard` adds public fields `SemanticReadPlan.blocks`,
  `SemanticReadPlan.shadowed_calls` and `StatementScope.merged_joins`, and adds private fields to public structs:
  `ExecGrantStore.entries/counter`, `StepUpRegistry.challenges/counter`,
  `Classifier.config/oracle/statement_unknown_guarded`,
  `AllowOnceStore.entries/counter`, `SchemaPolicySet.per_schema`,
  `StatementClass.r15_derivation`, `CiToken.secret/scope/deadline`,
  `EditionIdentifier.0`,
  `SessionLevelState.current_level/max_level/protected/scope_ceiling/elevation`,
  `ClassifierConfig.allow_list/block_patterns/guard_unresolved_qualified_calls`,
  `OperatorPureFunctionRestriction.independent/allowlist`,
  `OperatorPureFunction.0`, `MonotonicDeadline.deadline/generation`,
  `GuardDecision.verdict_certificate/certificate_derivation`,
  `SchemaPolicy.mode/allow_dml/deny_ddl/deny_all/deny_patterns`, and
  `OperatorPureFunctionAllowlist.entries`.
- `oraclemcp-db` adds a variant to `ReadPlanProofError` and private fields to public
  structs:
  `CqnQueryRegistration.registration_id/query_id`, `IamTokenSourceHandle.0`,
  `RedactedOracleConnectionInfo.0`, `RedactedOracleBinds.0`,
  `OfficialOracleConnection.options/actor/wire_limits/closed`,
  `NativeRedactionPolicy.object_schema/object_name/policy_name/column_name`,
  `RedactedNamedOracleBinds.0`, `OracleCatalogResolver.context/entries`,
  `RustOracleConnection.opts/inner/wire_limits/cqn_client_ids`,
  `OracleBackendCapabilities.password/pem_wallet/iam_token/auto_login_wallet/driver_cx_only`,
  `DbRequestQuota.inner`, `QueryRowStream.inner`,
  `ProfileMaskingSalt.salt_id/bytes`, `OracleBackendRegistration.backend/capabilities`,
  `OracleConnectionManager.opts`, `CqnDriverNotification.registration_id`,
  `OraclePool.manager/settings/state/capacity/request_limits`,
  `RedactedOracleBind.0`, `OracleCatalogResolverCache.state`, and
  `OracleRoutineArg.bind`. It removes `sample_rows`, `read_lob`, and `LobText`;
  changes `explain_plan` from 4 to 6 parameters,
  `resolved_relations_read_purity` from 3 to 4,
  `plan_cost_estimate` from 2 to 4, and changes
  `extract_catalog_rowsets` from one generic parameter to none.
- **Reviewed 0.12 API additions:** `oraclemcp-db` exposes the whole-closure
  `catalog_facts` API from bead
  `oraclemcp-root-train-0-12-oraclemcp-0-12-0-driver-cx-0-10-pvlqq.10.9`:
  `ClosureDatabaseIdentity`, `DmlTarget`, `ClosureMember`, `RoutineClosure`,
  `ClosureFactKey`, `MemberFact`, `DependencyFact`, `TriggerFact`, `ClosureFacts`,
  `Revalidation`, `ClosureFactStore`, `CLOSURE_FACT_SCHEMA_VERSION`, the
  `MAX_CLOSURE_*` bounds, `extract_closure_facts`, `revalidate`, and
  `fact_record_valid`; its `CatalogQueryId` enum gains the closure identity,
  member, routine-authid, compiler-settings, source, dependency, and trigger
  query IDs. Bead
  `oraclemcp-root-train-0-12-oraclemcp-0-12-0-driver-cx-0-10-pvlqq.14.3`
  exposes the editions probe API in `oraclemcp-db`: `EditionsCatalogCapabilities`,
  `EditionsCatalogColumn`, `EditionsEnabledProof`, `EditionsProbeAuditRecord`,
  `EditionsProofStatus`, `MAX_EDITIONED_TYPES`, `probe_editions_catalog`, and
  `probe_editions_enabled`; `CatalogQueryId` gains its version/capability,
  owner, and editioned-type query IDs.
  `CatalogQueryId` also gains the `RedactionInstallationEvidence` query for
  the Data Redaction policy probe in bead
  `oraclemcp-root-train-0-12-oraclemcp-0-12-0-driver-cx-0-10-pvlqq.10.19`.
  Bead
  `oraclemcp-root-train-0-12-oraclemcp-0-12-0-driver-cx-0-10-pvlqq.8.2`
  adds `list_objects_by_types` and `search_objects_by_types`, public
  object-type constants and accessors for catalog/compile/DDL/patch/source
  operations, `normalize_source_search_object_type`, and
  `CatalogQueryId::ListObjectsByTypes` (`CatalogQueryId::ALL` now has 169
  entries).
  `oraclemcp-error::ReasonCategory` adds `EditionsNotEnabled` for the
  version-aware owner/object-type editions probe in bead
  `oraclemcp-root-train-0-12-oraclemcp-0-12-0-driver-cx-0-10-pvlqq.14.3`;
  its serialized wire value is the string `EDITIONS_NOT_ENABLED`.
- `oraclemcp-verifier` adds private fields `TestAttestation.artifacts`,
  `command`, `created_at`, `frame`, `git_sha`, `lane`, `repo`, `schema`,
  `tests`, and `toolchain`.
- Least-privilege reads now admit when OLS, RAS, or Data Redaction evidence
  cannot be read, with relation-scoped response observations, a signed audit
  marker, and an online doctor warning. `require_security_feature_evidence =
  true` restores strict refusal; protected profiles imply strict mode, and a
  proven policy still refuses regardless of profile.

- **0.11.0 release candidate.** The audit/security hardening, fail-closed
  classifier default, official Oracle connect-time fallback build, blocking
  Free23 PL/SQL round trip, and scheduled guard fuzz corpora are recorded for
  the pending `v0.11.0` tag; the detailed release notes remain below.

### Security

- **A name that Oracle cannot see as a column no longer passes as one.** Oracle
  then calls the function of that name, so a read could run a function that
  writes. Such a name is now refused in an `ON` condition before a later join, in
  the `ORDER BY` of an inline view, in `OFFSET`/`FETCH`, `AS OF` and
  `PARTITION FOR`, outside a `PIVOT` that consumes the column, and where the
  column list of a `WITH` query renames it. The name of a `PIVOT`'s source is
  refused outside the `PIVOT` too: `pkg.fn` would call the package there.
- **A subquery in the row limit of a `UNION`, `INTERSECT` or `MINUS` is refused.** It
  ran unchecked, so it could call a function that writes.
- **A function named like an SQL word is recognised as a call.** A schema function
  called, for example, `notify`, `position`, `uuid`, `session_user` or `extract`
  was taken for SQL syntax or a built-in. A word now counts as syntax only where
  Oracle has that syntax, and as a built-in only if Oracle prefers the built-in
  over a function of the same name.
- **A `sql_policy` rule governs every tool that returns application rows,**
  including both sides of `oracle_diff` and the witness of `oracle_preview_dml`,
  and its `require_level` floor binds reads.
- **A synonym, a view or a function no longer hides a governed table.** A read or
  write that reaches a governed object under another name, or calls a function
  that reads it, is refused. So is an `UPDATE` or `DELETE` on a view while a rule
  selects a schema or object.
- **A function name without parentheses is checked in `INSERT`, `UPDATE`, `DELETE`
  and `MERGE` too.** Oracle calls such a function wherever the name is not a column,
  so a dry run or a harmless-looking write could run code that writes and commits.
  Every such name is now looked up in the database. If a function, type, operator or
  synonym answers to it, the statement is refused and the message names it.
- **Triggers and packages are checked for functions named like a built-in.** A
  trigger, package, type or stored function that reads a schema's own function named
  `MAXVALUE`, `MINVALUE`, `SOME`, `NEW` or `USING` ran it unchecked. A write or
  package tool that reaches such code is now refused.
- **Reads look up the built-in names that lose against your own function.** Oracle
  runs a schema's own `VECTOR_DISTANCE` (before 23ai), `REGEXP_LIKE`, `REMAINDER`,
  `SOME`, `MAXVALUE` or `MINVALUE`, and the function named inside `REF(x)` and
  `VALUE(x)`. A read using such a name is refused if something of that name exists.
- **A method of an object column is no longer taken for a harmless function of the
  same name.** The method could run in a read.

### Fixed

- A `TIMESTAMP WITH LOCAL TIME ZONE` value from a database whose own time zone
  (`DBTIMEZONE`) is not UTC came back shifted by that offset.
- Such a value now always carries its offset, also inside a returned `REF CURSOR`. In a
  session with a named time zone such as `Europe/Vienna` it is returned in UTC (`Z`)
  instead of being refused.
- A table with more than 31 partitions was refused as unresolved.
- Ordinary reads that were refused now run: `ORDER BY` inside an inline view, a
  column of an inline view without an alias, `WITH` queries with a column list, and
  `ORDER BY` a column after `UNION`, `INTERSECT` or `MINUS`.

### Changed

- **Windows: service state is now private to your user.** The state directory and
  its files get an access list with only your account, as the audit files already
  had. Existing directories are tightened at the next start, also when they
  belong to Administrators or SYSTEM, as after running an earlier version in an
  elevated prompt. This owner rule now applies to the audit files as well. If
  another account owns the directory, or you may not change it, the start is
  refused and the error shows how to repair it.
- **Windows: one account per state directory.** A directory that is already
  private to another account, for example that of a service, is refused and the
  error names the account.
- **Windows: the audit log and its WORM copy need a dedicated folder.** An
  existing folder that others can open and that also holds other files, or the
  root of a drive, is refused, because making it private would lock out everyone
  else. Rotated logs named like `audit.jsonl.1` may stay there.
- **Windows: a state path through a junction, symbolic link or mounted folder is
  refused.** The error names the folder. Set `XDG_STATE_HOME` to the real path.
- **Windows: no repair command for a name that ends in a dot or a space.**
  Windows would apply it to a different path, so the error only names the path.
- While a `sql_policy` has a rule that selects a schema or object, every
  statement with a subquery is refused, whichever tables it names.
- Reads that call Oracle Text `CONTAINS(...)`, `COLLECT(...)`, `JSON(...)` or the
  old `EXTRACT(xml, path)` are refused for now: a schema can have its own function
  of that name. `SELECT UNIQUE (id)` is refused too; use `DISTINCT`.
- Reads with `UNPIVOT` are refused. Next to a `PIVOT`, only `*` and the plain
  names of the columns it leaves alone can be selected.
- An object attribute or JSON path in an inline view or `WITH` query
  (`t.addr.city`) needs an alias before the outer query can use it.
- Built on `oraclemcp-driver-cx` 0.10.0, the PL/SQL engine 0.8.0 and, for the
  alternate backend, the official `oracledb` 26.0.0-beta.7. With the new driver a
  server addressed by IP is checked only against the IP entries of its certificate,
  and a connect string with `SOURCE_ROUTE` or `HTTPS_PROXY` is refused, because
  ignoring them would connect somewhere else.
- Writes that call a function over a database link are refused: its code cannot be
  checked from here.

### Known limitations

- If the database's own time zone is a named region, reading a
  `TIMESTAMP WITH LOCAL TIME ZONE` value is refused, because the server does not send
  the region's daylight saving rules. With the default driver the message names the
  `CAST` that works.
- `oracle_explain_plan` returns no rows and does not apply `sql_policy`. The
  triggers a write fires are not checked against it either.

## [0.11.1] — 2026-12-22

Security update for 0.11.0. Upgrade if a profile relies on the read-only guard,
on result masking, or on a `sql_policy`.

### Security

- **Subqueries no longer bypass the read-only proof
  ([#52](https://github.com/MuhDur/oraclemcp/issues/52)).** A view, a table with
  a VPD policy or an object with a function-based virtual column was refused at
  the top level but accepted inside `EXISTS`, `IN` or a scalar subquery. Every
  relation of every nested block now needs the same proof, for queries, diffs,
  subscriptions and DML witnesses. A nested block with a `WITH` clause, an
  inline view or a table function is refused.
- **A name that Oracle cannot see as a column no longer passes as one.** In an
  `ON` condition before a later join and in `OFFSET`/`FETCH`, Oracle calls the
  function of that name instead of reading the column, so a read could run a
  function that writes. Such a name is now refused.
- **A function named like an SQL word is recognised as a call.** A schema function
  called, for example, `notify`, `position`, `uuid`, `session_user` or `extract`
  was taken for SQL syntax or a built-in, so a read could run it even if it writes.
  A word now counts as syntax only where Oracle has that syntax, and as a built-in
  only if Oracle prefers the built-in over a function of the same name.
- **`oracle_sample_rows` and `oracle_read_clob` follow the rules of
  `oracle_query` ([#53](https://github.com/MuhDur/oraclemcp/issues/53)).** Both
  now prove the table read-only before reading it, so views and VPD-protected
  tables are refused, and both apply the profile's result masking with an
  audit-bound `mask_certificate`.
- **Result masking covers operator-defined read tools and the witness rows of
  `oracle_preview_dml`.** Both used to return unmasked values.
- **A `sql_policy` rule governs every tool that returns application rows.**
  Rules were not applied to `oracle_sample_rows`, `oracle_read_clob`,
  `oracle_diff`, operator-defined read tools and `oracle_preview_dml`. Sampling
  and LOB reads cannot carry a row predicate, so they refuse a table that has one
  and point to `oracle_query`. The diff, preview and operator-defined tools
  report the applied policy in their response.
- **`require_level` binds reads.** The floor was ignored for every `SELECT`.
- **A synonym or an updatable view no longer hides a governed table.** Rules were
  matched against the name in the statement only. A read or write that reaches a
  governed object through a synonym is refused, and so is an `UPDATE` or
  `DELETE` on a view while a rule selects a schema or object.
- **Vulnerable dependencies are updated**: rustls, rustls-webpki, webpki-roots,
  serde_json, cap-primitives, ctutils, rustix, anyhow and Arrow, and in the dashboard
  seroval, source-map-js, Vite and Vitest.
  curve25519-dalek 4.1.3 (RUSTSEC-2026-0620) has no compatible fix yet, so the
  release binaries, the images and `install.sh --source` select its unaffected
  serial backend. For a direct `cargo install oraclemcp` on a nightly toolchain,
  set `RUSTFLAGS='--cfg=curve25519_dalek_backend="serial"'`.

### Fixed

- A table with more than 31 partitions was refused as unresolved.

### Changed

- While a `sql_policy` has a rule that selects a schema or object, every
  statement with a subquery is refused, whichever tables it names.

### Known limitations

- The read-only proof does not cover a fine-grained auditing (FGA) handler on the
  table. That proof ships with 0.12.0.
- Reads that call Oracle Text `CONTAINS(...)`, `COLLECT(...)`, `JSON(...)` or the
  old `EXTRACT(xml, path)` are now refused: a schema can have its own function of
  that name, and 0.11.1 cannot tell the two apart yet. `SELECT UNIQUE (id)` is
  refused too; use `DISTINCT`.
- Before Oracle 23ai, which introduced it, a schema's own function named
  `vector_distance` is still taken for the built-in.
- `oracle_explain_plan` shows the plan of a statement a `sql_policy` rule denies.
  It returns no rows.
- In a `READ_WRITE` profile, a function called inside an `INSERT`, `UPDATE`,
  `DELETE` or `MERGE` can read a table that a `sql_policy` rule denies.
- A quoted column with a lowercase non-ASCII letter, such as `"Xä"`, is mistaken for
  the unquoted name `xä`. Oracle reads that as `XÄ` and runs a function of that name.
- A `TIMESTAMP WITH LOCAL TIME ZONE` column comes back shifted by the database's own
  time zone when `SELECT DBTIMEZONE FROM dual` is not `+00:00`. Until 0.12.0, read it
  as `CAST(col AS TIMESTAMP(9) WITH TIME ZONE)`. 0.11.0 does the same.

## [0.11.0] — 2026-09-17

A hardening pass over the dashboard, the audit shipper, and the release /
installation path, plus a driver repin to `driver-cx` 0.9.2. The fail-closed SQL
guard and the `READ_ONLY < READ_WRITE < DDL < ADMIN` operating-level ladder are
unchanged in contract.

### Documentation

- **The README is rewritten to a concise, professional front page**
  (1,606 → ~270 lines) with a short driver story (the in-house pure-Rust driver
  is primary; the official `oracledb` crate — handed to Oracle in a friendly
  handshake — is in beta and ships purely as a connect-time fallback), an
  at-a-glance capabilities table, a governed-dimensions table, a
  Mermaid safety-flow and driver-routing diagram, and an evidence-backed "How it
  compares" table vs. Oracle's SQLcl MCP. The full operator/config depth is
  referenced from [`docs/configuration.md`](docs/configuration.md) and
  [`docs/operations.md`](docs/operations.md).
- **The README is decoupled from CI proof gates.** `dashboard_e2e.rs`,
  `release_surface_sync_check.sh`, and `container_supply_chain_contract_test.sh`
  no longer assert dashboard/provenance/container-contract markers against the
  front-page README; each proof stays enforced against its source of truth (the
  dashboard source, `docs/operations.md`, `docs/toolchain.md`, the pinned-nightly
  ADR, `behavior-inventory.md`, `Cargo.toml`, and `ci.yml`). The README is a
  user-facing surface, not a proof surface.

### Security

- **A Windows audit-DACL takeover is refused, and the private owner is
  normalized.** A durable-append audit handle whose directory DACL is owned by a
  principal other than the server is rejected rather than trusted, and the
  private owner is normalized before the file-identity check. See
  [ee2c04a7](https://github.com/MuhDur/oraclemcp/commit/ee2c04a7),
  [f0f2b54f](https://github.com/MuhDur/oraclemcp/commit/f0f2b54f).
- **Windows audit startup parents are hardened**, closing a DACL creation
  window. See [57e92012](https://github.com/MuhDur/oraclemcp/commit/57e92012).
- **The audit shipping lifecycle is hardened.** Spool ordering and shutdown
  bounds are tightened so a slow or reordered record cannot stall the shipper on
  the way out. See
  [323226b1](https://github.com/MuhDur/oraclemcp/commit/323226b1).
- **Audit head-anchor sidecars are read fail-closed.** Link, FIFO, and
  oversized sidecars are rejected through a bounded no-follow descriptor before
  audit verification or service startup can trust them.
- **Audit lock contention reads its PID hint from the authenticated descriptor.**
  An oversized or replaced lock sidecar can no longer trigger an unbounded
  pathname read before the competing writer receives its fail-closed refusal.
- **Audit DB-evidence verification remains memory-bounded.** `audit verify
  --with-db-evidence` now streams correlation data and caps report samples and
  unavailable-reason summaries instead of retaining a full ledger.
- **New audit ledgers bind their directory durability to the opened parent.** A
  directory replacement during startup now fails closed instead of allowing the
  audit/lock entries and their `fsync` to target different directories.
- **Audit ledgers, anchors, and WORM mirrors reject redirected parent paths.**
  Their Unix paths now walk each existing parent component without following
  links and retain that directory capability through child open, identity
  checks, and anchor replacement; a later parent swap is refused rather than
  silently reporting a parked or redirected artifact as configured.
- **CI evidence and operator idempotency remain bounded under races.** A
  regular-file replacement of a CI-lane snapshot is refused after descriptor
  open, and a fully live operator idempotency ledger refuses a new action until
  a lease completes or drops rather than growing past its configured cap.
- **Approved config writes and the entire durable-spool lifecycle retain
  no-follow directory capabilities.** A local parent-directory swap now
  refuses a config write before it can redirect it, and cannot redirect spool
  setup, recovery, record, checkpoint, or acknowledgement state to a
  substituted target.
- **The release and installation supply chain is hardened.** The release image
  Docker build context is made complete, and the installer service/PSSA naming
  path is corrected so a partial image or a colliding variable cannot ship. See
  [e725cc70](https://github.com/MuhDur/oraclemcp/commit/e725cc70),
  [4ac4b441](https://github.com/MuhDur/oraclemcp/commit/4ac4b441).
- **Non-driver auth and bounded state are hardened.** See
  [e4824cb4](https://github.com/MuhDur/oraclemcp/commit/e4824cb4).
- **Dashboard and governed runtime paths are hardened; dashboard actions fail
  closed** instead of acting on ambiguous state. See
  [d0fff94a](https://github.com/MuhDur/oraclemcp/commit/d0fff94a),
  [5911094c](https://github.com/MuhDur/oraclemcp/commit/5911094c).

### Fixed

- **Connection-pool capacity is panic-safe.** A capacity edge no longer panics
  the pool. See [c1163c15](https://github.com/MuhDur/oraclemcp/commit/c1163c15).
- **The installer service-variable collision is avoided.** See
  [f5f28801](https://github.com/MuhDur/oraclemcp/commit/f5f28801).
- **Dashboard UX repair pass.** Shell navigation and focus, recovery actions,
  Explorer search selection and loading state, lane-identity bindings, the audit
  layout and empty state, and visual semantics are corrected. See
  [668947c7](https://github.com/MuhDur/oraclemcp/commit/668947c7),
  [092c7136](https://github.com/MuhDur/oraclemcp/commit/092c7136),
  [773e2e8a](https://github.com/MuhDur/oraclemcp/commit/773e2e8a),
  [b545ebde](https://github.com/MuhDur/oraclemcp/commit/b545ebde),
  [123cd567](https://github.com/MuhDur/oraclemcp/commit/123cd567),
  [51ed1021](https://github.com/MuhDur/oraclemcp/commit/51ed1021),
  [6591a390](https://github.com/MuhDur/oraclemcp/commit/6591a390).
- **The dashboard UX evidence schema is corrected.** See
  [5950c50d](https://github.com/MuhDur/oraclemcp/commit/5950c50d).
- **Dashboard pairing discovers the live service listener.** `oraclemcp
  dashboard` now uses the actual kernel-bound address in the recorded
  service-instance listener (including an ephemeral `--listen ...:0` port)
  instead of silently probing the default `:7070`. See
  [8fa50275](https://github.com/MuhDur/oraclemcp/commit/8fa50275).
- **Explorer detail actions wait for current dashboard authority.** Viewing
  creation DDL or source stays disabled unless both the active dashboard session
  and its connection are successful, so retained stale state cannot present a
  doomed action as available. See
  [5685f55b](https://github.com/MuhDur/oraclemcp/commit/5685f55b).
- **Generated tool and configuration documentation is kept in sync with the
  default shipped surface.** See
  [2e186680](https://github.com/MuhDur/oraclemcp/commit/2e186680),
  [7008d6c1](https://github.com/MuhDur/oraclemcp/commit/7008d6c1), and
  [f9c04393](https://github.com/MuhDur/oraclemcp/commit/f9c04393).
- **Web and TLS dependency security updates are applied.** See
  [8a6c2fc4](https://github.com/MuhDur/oraclemcp/commit/8a6c2fc4) and
  [7ffa4132](https://github.com/MuhDur/oraclemcp/commit/7ffa4132).
- **The changelog pace gate requires a populated Unreleased section when
  user-facing changes are pending**, while allowing one release note to cover a
  coherent set of related changes.
- **The architecture fitness lint classifies only workspace dependencies**, so a
  non-workspace path cannot trip or excuse the gate. See
  [9f21829d](https://github.com/MuhDur/oraclemcp/commit/9f21829d).
- **Mutation-shard planning and the dashboard full-gate CI contracts are
  repaired.** See [3542ab29](https://github.com/MuhDur/oraclemcp/commit/3542ab29),
  [ed362594](https://github.com/MuhDur/oraclemcp/commit/ed362594).
- **Driver-cx close evidence is bound to the exact SHA it proves**, so a
  release-proof record cannot widen its own scope. See
  [a46175c8](https://github.com/MuhDur/oraclemcp/commit/a46175c8).
- **The documented workspace crate count is corrected.** See
  [3a17a92b](https://github.com/MuhDur/oraclemcp/commit/3a17a92b).

### Added

- **Tool and config docs are generated from the code, not hand-written.** The
  README tool/alias tables and the `docs/configuration.md` field reference
  (including the governance/arc knobs) are rendered from the tool registry and
  the typed config structs by `oraclemcp robot-docs tools|config --markdown` and
  filled by `scripts/docs_generate.sh`; `--check` fails on drift and is wired
  into the CI `boundary` job. `robot-docs guide` now lists every registered
  tool. Tracked by beads `oraclemcp-2q4em.3.1`/`2q4em.3.2`.
- **The operator dashboard is focused on database workflows** and split into
  focused UI modules. See
  [084ab1d6](https://github.com/MuhDur/oraclemcp/commit/084ab1d6),
  [4a128010](https://github.com/MuhDur/oraclemcp/commit/4a128010).

### Changed

- **The official `oracledb` beta adapter now ships in every artifact as a
  bounded, acquisition-only alternate.** `driver-cx` remains the primary and
  permanent IAM/cwallet route; an opened session is never retried or migrated.
- **The blocking Free23 matrix now proves a PL/SQL round trip** for a function,
  procedure, and package, while scheduled guard fuzzing retains its isolated
  coverage corpus across successful campaigns.
- **The server is repinned to the `driver-cx` 0.9.2 driver**, with the
  dual-driver backend contract documented. See
  [4394006b](https://github.com/MuhDur/oraclemcp/commit/4394006b),
  [5f9e2c8b](https://github.com/MuhDur/oraclemcp/commit/5f9e2c8b).
- **The native-Windows runtime CI lane is demoted to advisory** while the
  Windows audit-DACL strict-ownership fix is under active repair (tracked by
  bead `oraclemcp-xuaea`); the Windows installer/service packaging lane remains
  required. See
  [f93d2a66](https://github.com/MuhDur/oraclemcp/commit/f93d2a66).

## [0.10.0] — 2026-07-26

This line was planned as `0.9.1`. It is `0.10.0` because the work below removes
public API, and on a `0.x` line the minor position is the breaking one — the
same call the driver made at `0.8.0`. `cargo semver-checks check-release` is the
gate that forced it, and suppressing that report was never an option: a removed
error variant and a reshaped dictionary signature are exactly what a downstream
consumer needs to be told about.

This is a large field-hardening release — 914 commits since 0.9.0 — weighted
toward correctness fixes, a self-sufficient local integration rig that can catch
real regressions without a hosted database, and supply-chain / audit hardening.
It ships on the pure-Rust thin `oracledb` 0.9.1 driver; the fail-closed SQL
guard and the `READ_ONLY < READ_WRITE < DDL < ADMIN` operating-level ladder are
unchanged in contract.

### Breaking

- The dead session-lease subsystem is gone. `oraclemcp-error` drops
  `OracleMcpError::LeaseRequired`, and `oraclemcp-db` drops `LeaseManager`,
  `LeaseInfo`, `LeaseId`, `PreviewImpact`, and `require_lease_id`. Nothing in
  the shipped surface routed through it.
- Dictionary reads are now bounded at the source rather than trusted to be
  small. `compile_errors`, `describe_constraints`, `plscope_identifiers`, and
  `plscope_statements` take a `max_rows` cap, and `get_sources_by_name` takes an
  inclusive line range, so each grew parameters.
- `oraclemcp_guard::corpus::CorpusRecord` is `#[non_exhaustive]`. Its doc
  comment already said the record was constructible only through the two
  redact-then-verify constructors; the attribute makes that a rule rather than
  a request, and stops a downstream crate assembling a corpus record around an
  unredacted statement the guard never proved safe.

### Added

- **Bounded, self-disclosing source reads.** `oracle_get_source` takes an
  inclusive line range and reports the range it actually returned; source search
  caps its line and fetch ranges. A large object can no longer return an
  unbounded payload, and the caller is told exactly what slice it got. See
  [b2623a51](https://github.com/MuhDur/oraclemcp/commit/b2623a51),
  [d2a7190d](https://github.com/MuhDur/oraclemcp/commit/d2a7190d).
- **A refusal audit trail.** Guard refusals now leave an unsigned, configurable
  audit floor, so a denied statement is recorded even when full audit signing is
  disabled. See
  [db9c17f3](https://github.com/MuhDur/oraclemcp/commit/db9c17f3),
  [f89e3e8b](https://github.com/MuhDur/oraclemcp/commit/f89e3e8b).
- **Local OAuth diagnosis in `doctor`.** `oracle doctor` validates an OAuth
  token's posture locally, before any live connection, so a misconfigured token
  is caught at setup rather than at first use. See
  [2354d915](https://github.com/MuhDur/oraclemcp/commit/2354d915).
- **Explicit pure-function authority in the guard.** The classifier now declares
  the exact set of built-ins it treats as side-effect-free instead of inferring
  it. See [1365e0d1](https://github.com/MuhDur/oraclemcp/commit/1365e0d1).
- **Oracle session teardown hooks** for deterministic cleanup when a lane is torn
  down. See [fae24cba](https://github.com/MuhDur/oraclemcp/commit/fae24cba).
- **A CI-heartbeat lane on the operator dashboard**, surfacing live CI lane
  health. See [84c37d95](https://github.com/MuhDur/oraclemcp/commit/84c37d95).
- **Verifiable test attestations.** The verifier emits signed test attestations,
  and the web dashboard verifies them in-browser with WebCrypto — a released
  build can prove which tests were signed. See
  [0c115340](https://github.com/MuhDur/oraclemcp/commit/0c115340),
  [3ca531e9](https://github.com/MuhDur/oraclemcp/commit/3ca531e9),
  [4073d6e0](https://github.com/MuhDur/oraclemcp/commit/4073d6e0).
- **A self-sufficient local integration rig** that catches real regressions
  without a hosted database: an L1/L2 container harness, a synthetic TCPS lane, a
  VPD/RLS lane that actually catches a fail-open, real idle-kill / AFTER-LOGOFF
  lanes, an environment preflight that cannot report false health, and vendored
  MIT sample schemas under enforced provenance. See
  [91e46505](https://github.com/MuhDur/oraclemcp/commit/91e46505),
  [d6aafc64](https://github.com/MuhDur/oraclemcp/commit/d6aafc64).

### Security

- **OAuth rejection reasons stay off the wire.** Token-rejection detail is no
  longer returned to the client; the failure response is uniform. See
  [dc092cdc](https://github.com/MuhDur/oraclemcp/commit/dc092cdc).
- **A misconfigured custom tool refuses startup.** A custom tool whose declared
  operating level exceeds the ceiling, or that names a forbidden operation, now
  fails the server at boot instead of loading with a weakened signature. See
  [ae3aed82](https://github.com/MuhDur/oraclemcp/commit/ae3aed82).
- **Read-purity proofs are restricted by operator entries**, so the set of
  constructs the guard treats as provably read-only cannot widen implicitly. See
  [3eae7815](https://github.com/MuhDur/oraclemcp/commit/3eae7815).
- **DRCP session identity is cleared before reuse**, so a pooled connection
  cannot carry a prior principal's identity into the next lease. See
  [e724338c](https://github.com/MuhDur/oraclemcp/commit/e724338c).

### Fixed

- **A shutdown lost-wakeup that hung the audit shipping-spool worker join.** The
  server could deadlock on shutdown waiting on a worker that had already parked.
  See [36765d83](https://github.com/MuhDur/oraclemcp/commit/36765d83).
- **Audit hash-chain hardening.** The preimage, serialization, and error paths
  were tightened, and every CEF record separator (not just CR/LF) is escaped, so
  a crafted value cannot forge or split an audit record. See
  [89536b02](https://github.com/MuhDur/oraclemcp/commit/89536b02),
  [1dae5692](https://github.com/MuhDur/oraclemcp/commit/1dae5692).
- **OCIDs are redacted in operator-facing prose and OTLP telemetry**, not only in
  SQL. See
  [bc061ae9](https://github.com/MuhDur/oraclemcp/commit/bc061ae9),
  [6af082c6](https://github.com/MuhDur/oraclemcp/commit/6af082c6).
- **Uncertain row-stream sessions are quarantined, not reused.** A streaming
  query whose session state is in doubt is retired rather than handed to the next
  caller. See
  [312cbedc](https://github.com/MuhDur/oraclemcp/commit/312cbedc),
  [89123bb9](https://github.com/MuhDur/oraclemcp/commit/89123bb9).
- **Connection state is reported only as observed.** Liveness quarantine is
  preserved and connectivity is never claimed beyond what was measured. See
  [a7a19c80](https://github.com/MuhDur/oraclemcp/commit/a7a19c80),
  [ea6fd1f0](https://github.com/MuhDur/oraclemcp/commit/ea6fd1f0),
  [637ba0d0](https://github.com/MuhDur/oraclemcp/commit/637ba0d0).
- **OAuth failures are actionable**, premature IAM-source wiring was withdrawn,
  and IAM token profiles are configured as refreshable sources. See
  [381c4703](https://github.com/MuhDur/oraclemcp/commit/381c4703),
  [f5c4ec5f](https://github.com/MuhDur/oraclemcp/commit/f5c4ec5f),
  [0829fde3](https://github.com/MuhDur/oraclemcp/commit/0829fde3).
- **Windows can authenticate its own durable-append audit handle** — it is opened
  readably so the file-identity check works on Windows. See
  [1030b6dc](https://github.com/MuhDur/oraclemcp/commit/1030b6dc).
- **Browser dashboard pairing sends its origin**, so origin-bound replay
  protection works from the browser. See
  [9b127a2e](https://github.com/MuhDur/oraclemcp/commit/9b127a2e).
- **The server metrics site advertises only allowlisted tool labels**, bounding
  metric cardinality. See
  [8234ce5e](https://github.com/MuhDur/oraclemcp/commit/8234ce5e).
- **Transitive `postcss` bumped `8.5.16 → 8.5.23`** to clear GHSA-r28c-9q8g-f849
  (path traversal in source-map auto-loading) in the dashboard build. See
  [92d391e9](https://github.com/MuhDur/oraclemcp/commit/92d391e9).

## [0.9.0] — 2026-07-18

### Breaking

- `GuardDecision` now exposes `non_transactional_effect` and
  `query_effect_requires_fetch`. Callers that construct the public struct must
  initialize both fields. The metadata is required to keep sequence and
  query-triggered effects behind explicit confirmation, so this line advances
  to 0.9 rather than suppressing the breaking-change report.

### Added

- A separately bounded, mandatory-mTLS control listener can reserve remote
  operator and readiness capacity before general HTTP parsing. Certificate
  identity must be registered and operator-allowlisted; handshake, header, and
  body deadlines are absolute. See
  [2bc4c68](https://github.com/MuhDur/oraclemcp/commit/2bc4c68).
- Stateful HTTP/SSE notifications are scoped to the owning MCP stream, with
  isolated progress tokens, bounded replay, deterministic gaps, and catalog
  refresh signals for elevation, de-escalation, and TTL expiry. See
  [9cc1299](https://github.com/MuhDur/oraclemcp/commit/9cc1299) and
  [c866330](https://github.com/MuhDur/oraclemcp/commit/c866330).

### Security

- Session leases now use opaque random handles bound to the authenticated
  owner; revocation is linearized and uncertain database calls quarantine the
  session before reuse. See
  [a32b168](https://github.com/MuhDur/oraclemcp/commit/a32b168),
  [81eae00](https://github.com/MuhDur/oraclemcp/commit/81eae00), and
  [6ca5a84](https://github.com/MuhDur/oraclemcp/commit/6ca5a84).
- The fail-closed resolver gained a mock-free adversarial Oracle corpus and no
  longer misclassifies multipart package values as relation-qualified names.
  The corpus covers hidden writes, VPD, synonyms, overloads, ambiguity, and
  invalidation without executing candidate routines. See
  [ebf9bbe](https://github.com/MuhDur/oraclemcp/commit/ebf9bbe).

- New audit records use schema v6 and replace the historical raw SQL preview
  with a fixed redaction marker before hashing, signing, local JSONL storage,
  WORM mirroring, or SIEM encoding. Exact and normalized SQL hashes remain for
  correlation, while custom `Debug` implementations keep current draft SQL and
  historical previews out of logs. Signed v1-v5 records remain verifiable
  byte-for-byte and are not silently rewritten.
- Audit hash-chain schema v5 now encodes optional values with explicit presence
  tags and uses stable, length-framed canonical bytes. This prevents
  `rows_affected = null` from authenticating as `u64::MAX`; historical v1-v4
  records continue to verify byte-for-byte without rewriting the audit log.

## [0.8.0] — 2026-07-09

### Changed

- Adopted the independent `oracledb` driver **0.8.2** (via 0.8.1) and
  `asupersync` 0.3.5; the server and driver now version separately. Wired the
  driver's new accessors (K1 certificate-expiry and wallet cross-check, K2).

### Added

- **K10 streaming query results over MCP.** `oracle_query` can stream rows
  incrementally as cursor-chunked Server-Sent Events, with the fail-closed guard
  still classifying the statement before any row is fetched.
- **K9 flashback AS-OF read mode.** A structured `as_of` parameter selects a
  read-consistent point in time; the classifier is untouched.
- **K2 live server-capability probe.** `oracle_capabilities` reports the
  connected server's actual feature set (`ServerFeatures`).

### Security

- **`oracle_query_execute` re-classifies and re-gates at apply time (SEC-1).** A
  previewed statement is never trusted on its stored verdict; the classifier and
  operating-level check run again before execution.

### Breaking

- `ErrorEnvelope` and `GuardDecision` gained structured-reason fields
  (`structured_reason` / `reason_category` / `offending_construct`) — additive
  diagnostics that require a minor bump under 0.x SemVer.

## [0.7.2] — 2026-07-06

### Security

- **PL/SQL `CREATE OR REPLACE` now requires the `DDL` operating level (bead
  `p0d6`).** Replacing a stored `PROCEDURE`/`FUNCTION`/`PACKAGE`/`TRIGGER` was
  leveled by its PL/SQL body and floored at `READ_WRITE` — one tier below
  `CREATE OR REPLACE VIEW` and `oracle_patch_source` — letting a `READ_WRITE`
  principal replace stored code (definer-rights escalation). It now floors at
  `DDL` (`max(Ddl, body_level)`; a dangerous body still escalates to
  `Forbidden`), and `oracle_create_or_replace` audits under its own tool name.
- Closed a classifier subquery-DML bypass, an audit forged-anchor bypass, an
  auth misclassification, and an audit file-lock gap; interior-fork resume now
  refuses fail-closed.

### Added

- **Keyed full-chain audit verification on resume + parent-directory fsync
  (bead `g4xi`).** A forged interior audit record with a bad MAC now refuses
  startup when the key is present; the audit log's directory entry is fsynced
  so it survives a crash immediately after create.
- Broader governed-tool e2e coverage across all live lanes (bead `rsya`):
  `switch_profile`, `sample_rows`, `read_clob` caps, custom-tool `READ_ONLY`
  enforcement, `DBMS_OUTPUT` caps, `explain_plan`/`PLAN_TABLE` gating.
- Adopted `oracledb` 0.7.2 — pre-23ai cross-version driver fixes (direct-path
  load, break/cancel recovery framing, TPC token, and the below-floor 12.2
  `al8sqlsig`/`oaccolid` write-gate fixes).

### Fixed

- **Connect-error redaction hardened (bead `p0sd`).** Redaction now scrubs
  decomposed host/port/service and case-insensitive Oracle-uppercased
  identifiers (closing two leak paths), with min-length + word-boundary guards
  so it never over-redacts. Mid-cancel/timeout session discard now keys off the
  structural `Cancelled` error kind, not fragile message-text markers.
- Audit hash-chain resumes across restarts; tail-truncation anchor detection;
  MCP protocol-revision hygiene; deterministic shutdown wakeup.

## [0.7.1] — 2026-07-04

### Added

- Adopted `oracledb` 0.7.1: OCI wallet parity (encrypted `ewallet.pem`
  decryption, first-class `ewallet.p12`, always-on `cwallet.sso`) so an
  untouched ADB wallet zip connects directly; Oracle 11g and older servers are
  refused with a structured protocol-floor error instead of a decode error;
  a failed login on pre-23ai servers surfaces the real `ORA-01017` instead of
  an unexpected-MARKER connect error.

### Fixed

- Classifier (tightening): `WITH cte … UPDATE/DELETE/INSERT/MERGE` — a
  CTE-smuggled top-level write that parses as a query — is now always
  classified as a guarded write, never read-only.
- Fixed chrono `TIMESTAMP WITH TIME ZONE` values shifting the instant by the
  display offset (driver 0.7.1; found by the new rust-vs-python ground-truth
  differential, which now runs an identical 29-case statement corpus through
  both drivers field-by-field).
- An explicit `ORACLEMCP_CONFIG` that is empty, relative, missing, or a
  directory is now a hard, actionable error (or falls through to discovery for
  the empty case) instead of silently loading an empty config.
- `setup` Codex snippets emit the command as a TOML literal string, so
  backslash paths and quotes can no longer produce unparseable TOML.
- e2e harness: skips can no longer be miscounted as passes; the version-matrix
  e2e hard-fails when live mode is requested but lane credentials are missing.

## [0.7.0] — 2026-07-04

**oraclemcp now works against pre-23ai Oracle servers (18c/19c/21c
generation).** A fresh-install field test against a 19c fleet found that every
connect failed during the TNS handshake; the root causes were fixed upstream in
the thin driver and adopted here, with a standing multi-server-version test
gate so the server-generation envelope can never silently narrow again.

### Added

- Adopted `oracledb` 0.6.0 (deliberate exact-pin bump): TNS RESEND handling,
  classic (non-fast-auth) session establishment, version-gated function
  headers, and classic response framing. Live-verified end to end on Oracle XE
  18, XE 21, and FREE 23ai — `doctor --online` connectivity and real
  `oracle_query` calls through the MCP surface.
- Operating-level ladder e2e across the Oracle version matrix
  (`scripts/e2e/oracle_version_matrix.sh`): per-lane doctor, READ_ONLY
  value-asserted reads plus write refusal, preview → grant → elevation → DML
  rollback-by-default then granted commit, governed DDL create/drop, drop back
  to READ_ONLY, audit evidence. Wired into the release checklist as a required
  gate.
- Actionable connect-failure envelopes (`ConnectFailureKind`): driver handshake
  failures map to structured error classes with plain-language messages and
  `next_actions` (including `ORACLEDB_TRACE_CONNECT` triage guidance), surfaced
  identically by `doctor --online`.
- Config discovery honors `$XDG_CONFIG_HOME/oraclemcp` ahead of
  `~/.config/oraclemcp` (`ORACLEMCP_CONFIG` stays highest).
- `install.sh`: explicit `--target` accepts the published `linux-gnu` triples;
  `--dry-run` states the cosign soft-skip / require-mode posture up front.

### Fixed

- `setup` MCP snippets default to the resolved real binary instead of a
  never-created wrapper path; explicit `--wrapper-path` states the wrapper must
  exist first.
- `setup` install hint no longer suggests bare `cargo install` (which fails on
  stable); it lists the installer one-liner, `self-update`, and
  `cargo binstall`, with the nightly-pinned source build as the escape hatch.
- `initialize` echoes a supported client-offered `protocolVersion` per the MCP
  spec, and the HTTP `MCP-Protocol-Version` gate accepts the same enumerated
  set (still fail-closed on unknown versions).
- `doctor` prints its checks in numeric order.

## [0.6.6] — 2026-07-02

### Fixed

- Recut the 0.6.5 release train as 0.6.6 after the pushed `v0.6.5` tag
  failed in release gates before publishing crates, binaries, GHCR images, or
  MCP registry metadata.
- Made the installer TTY smoke explicitly clear the inherited `CI` environment
  only for the pseudo-terminal child, so GitHub Actions still exercises the
  interactive guided install path that production shells see.

### Included

- Publishes the advanced dashboard release line: Change-Review board,
  schema-diff and migration export workflows, the selected 2D BigBoard
  signature skin, and release-gated per-view acceptance for those surfaces.
- Publishes the one-line install/update experience: guided TTY flow,
  non-interactive agent path, self-update, Windows installer parity, and
  structured JSON-line installer acceptance evidence.

## [0.6.5] — 2026-07-02

> The `v0.6.5` tag was pushed, but its workflow failed in release gates before
> external artifacts were published. Use `0.6.6`.

### Fixed

- Recut the 0.6.4 release train as 0.6.5 after the pushed `v0.6.4` tag
  failed in release gates before publishing crates, binaries, GHCR images, or
  MCP registry metadata.
- Made the installer TTY smoke test assert stable PATH-prompt fragments instead
  of one long absolute-path prompt, avoiding GitHub pseudo-terminal wrapping
  differences while still proving the exact `.bashrc` mutation.

### Included

- Prepared the advanced dashboard release line: Change-Review board,
  schema-diff and migration export workflows, the selected 2D BigBoard
  signature skin, and release-gated per-view acceptance for those surfaces.
- Prepared the one-line install/update experience: guided TTY flow,
  non-interactive agent path, self-update, Windows installer parity, and
  structured JSON-line installer acceptance evidence.

## [0.6.4] — 2026-07-02

> The `v0.6.4` tag was pushed, but its workflow failed in release gates before
> external artifacts were published. Use `0.6.6`.

### Fixed

- Recut the 0.6.3 release train as 0.6.4 after the pushed `v0.6.3` tag
  failed in release gates before publishing crates, binaries, GHCR images, or
  MCP registry metadata.
- Made the installer TTY smoke test tolerant of pseudo-terminal line wrapping
  around long PATH prompts while still verifying the exact prompt text after
  unwrapping.

### Included

- Prepared the advanced dashboard release line: Change-Review board,
  schema-diff and migration export workflows, the selected 2D BigBoard
  signature skin, and release-gated per-view acceptance for those surfaces.
- Prepared the one-line install/update experience: guided TTY flow,
  non-interactive agent path, self-update, Windows installer parity, and
  structured JSON-line installer acceptance evidence.

## [0.6.3] — 2026-07-02

> The `v0.6.3` tag was pushed, but its workflow failed in release gates before
> external artifacts were published. Use `0.6.6`.

### Fixed

- Recut the 0.6.2 release train as 0.6.3 after the pushed `v0.6.2` tag
  failed in release gates before publishing crates, binaries, GHCR images, or
  MCP registry metadata.
- Fixed the Windows installer static-analysis gate by making the invalid-PATH
  catch block explicit and renaming the PowerShell helper to use an approved
  singular noun.

### Included

- Prepared the advanced dashboard release line: Change-Review board,
  schema-diff and migration export workflows, the selected 2D BigBoard
  signature skin, and release-gated per-view acceptance for those surfaces.
- Prepared the one-line install/update experience: guided TTY flow,
  non-interactive agent path, self-update, Windows installer parity, and
  structured JSON-line installer acceptance evidence.

## [0.6.2] — 2026-07-02

> The `v0.6.2` tag was pushed, but its workflow failed in release gates before
> external artifacts were published. Use `0.6.6`.

### Added

- Prepared the advanced dashboard release line: Change-Review board, schema-diff
  and migration export workflows, the selected 2D BigBoard signature skin, and
  release-gated per-view acceptance for those surfaces.
- Prepared the one-line install/update experience: guided TTY flow,
  non-interactive agent path, self-update, Windows installer parity, and
  structured JSON-line installer acceptance evidence.

### Fixed

- First-run setup now writes a bootable starter profile, doctor reports exact
  remediation, and generated MCP snippets include paste-ready profile/path
  wiring.
- Fresh-host installers no longer hard-fail when cosign is absent at the
  default verification posture; SHA-256 remains mandatory and stricter
  `require` mode is available.

## [0.6.1] — 2026-07-02

### Changed

- Cut the interactive dashboard release line: governed Workbench, full dashboard
  views, plsql-intelligence IDE wiring, global search, version history, and the
  W8b proof bundle are release-gated through the B.8 dashboard acceptance suite.
- The tag release workflow now validates the npm wrapper package without making
  core signed releases fail on externally gated npm registry credentials. Actual
  npm publication remains in the manual `publish-npm.yml` workflow until npm
  package ownership or trusted publishing is configured.

## [0.6.0] — 2026-07-02

### Upgrade Notes

- See [`docs/upgrading-to-0.6.0.md`](docs/upgrading-to-0.6.0.md) for the
  operator checklist covering result JSON consumers, config schema 2 fields,
  HTTP lane/profile-switch behavior, lane-bound confirmation grants, audit
  migration, and dashboard Workbench gates.
- Query serialization now exposes structured Oracle values through the
  versioned `OracleCell.structured` contract instead of relying on
  ordinary-looking placeholder strings for non-text shapes. Consumers that
  inspect raw query JSON, including `plsql-mcp` catalog snapshot importers,
  should handle the structured contract-version tag, typed
  ARRAY/JSON/VECTOR/TSTZ/object/unsupported variants, and explicit
  truncation/cap markers. The default agent-facing caps remain conservative;
  larger catalog extraction must opt into `deep_decode` and explicit structured
  row/cell/byte/depth caps.
- Audit records now write `schema_version = 3` when they include expanded
  server-derived subject and DB evidence fields. Existing signed v1/v2 audit
  logs continue to verify; no log rewrite is required.
- Config files remain on `schema_version = 2`. Schema 1 configs still load, but
  use schema 2 for the new default-safe `monitor_profile`,
  `[http].dashboard_workbench`, and per-profile `dashboard_ddl_workbench`
  fields. These fields never raise profile ceilings or bypass protected
  profiles, confirmation, rollback, idempotency, or audit controls.
- `oracle_switch_profile` is now lane-aware in served stateful HTTP. The switch
  applies to the active principal/session lane, revalidates exposure and
  draining state before credential resolution, reloads profile-scoped custom
  tools, bumps the lane generation, and clears old grants. Failed switches leave
  the previous connection/profile in place.
- The N8 shared-principal safety path fails closed before Oracle I/O when a
  served HTTP request would otherwise share mutable dispatcher state across
  unsupported principals or sessions. Multi-agent HTTP deployments should use
  stateful sessions with per-client credentials, OAuth, or mTLS.
- Confirmation grants are opaque, single-use, lane-bound references. The legacy
  deterministic confirmation-MAC shape is retired; grants are bound to the
  statement/action digest, active profile, MCP session, dispatch lane,
  server-derived principal, and lane generation. Preview again after profile
  switches, level changes, expiry, lane close, or restart.
- The reserved `/operator/v1` API now requires server-derived operator authority
  from `[http.operator]` or the loopback local-owner default, and authorized
  operator actions require the signed audit chain before routing.
- `/mcp` now rejects unsupported `MCP-Protocol-Version` headers with typed JSON
  `400 unsupported_protocol_version`. `/operator/v1` now serves a generated
  schema bundle, REST/SSE read-only operator routes, and guarded action routes
  that forward through the existing MCP dispatcher.
- `/operator/v1` gated-action routes now accept or derive idempotency keys,
  replay same-key retries, and return typed in-progress/conflict responses
  without bypassing dispatcher-side confirmation grants or durable write intents.
- `/operator/v1/events` now keeps a bounded per-subject/per-lane replay ring and
  supports `cursor` / `Last-Event-ID` resume without crossing lanes.

## [0.4.1] — 2026-06-29

### Changed
- Bumped the exact pure-Rust thin driver pin to `oracledb` 0.5.1 so downstream
  `plsql-mcp` can validate the trio-stack live gate against the current
  rust-oracledb patch line.
- Kept the driver behind the same `oraclemcp-db` adapter seam and release
  metadata gates; no public API removals.

## [0.4.0] — 2026-06-23

Production-hardening line (no API removals from 0.3.0). Trust & safety depth,
async/adapter foundations, the read-only DBA suite, production ops, ergonomics,
and the oracledb driver cut-over.

### Added
- Hash-chained, HMAC-SHA256-signed out-of-band audit log wired into the served
  dispatch path, with an `audit verify` CLI and optional WORM/SIEM shipping.
- Compile-time capability narrowing (read handlers cannot spawn/connect out).
- Read-only DBA diagnostic suite: `oracle_db_health` and `oracle_top_queries`
  (privilege-degrading; AWR/diagnostics-pack license-gated).
- OTLP logs/metrics/traces + `/healthz`//`readyz`//`metrics`, with two-layer
  secret redaction (`db.statement`/`db.query.text` never exported).
- A1 read-only transaction backstop; B6 per-request budget bounds.
- Supply-chain integrity: CycloneDX SBOM, cosign keyless signing, multi-nightly
  CI, ADRs, severity policy.
- Canonical annotated `oraclemcp.example.toml` and `docs/configuration.md`.

### Changed
- Live Oracle access now uses the pure-Rust thin `oracledb` **0.5.0** driver
  (was 0.2.2 in 0.3.0); all driver use stays behind the single adapter seam.
- Full async DB path (dropped the blocking-connection facade; native async
  `oracledb::Connection` with cancellation-correct checkpoints).
- E5 `mcp_exposed` is a **per-profile opt-out** (exposed by default; set
  `mcp_exposed = false` to hide; no global flip).
- The nightly-toolchain requirement is owed to **asupersync** (`try_trait_v2`),
  not oracledb — oracledb 0.5.0 is stable-clean.

### Fixed
- Pool checkout retry no longer parks forever on a timer-less runtime.
- Default per-call timeout prevents a head-of-line hang.
- Hardened `traceparent` parsing (no panic under `panic=abort`); CSPRNG session
  ids; constant-time MAC comparisons; fail-closed SQL classifier on unparseable
  input.

## [0.3.0] — 2026-06-18

This is the thin-native line: Oracle Instant Client/ODPI-C thick mode, Tokio,
rmcp, Axum, and Hyper have been removed from the production server. The server
now builds around the pure-Rust `oracledb` driver, native MCP transports, and
Asupersync runtime boundaries. Because this removes thick-mode/stable-MSRV
assumptions, the next release is minor rather than patch.

### Added

- Thin-native performance and footprint evidence in
  `docs/performance-footprint.md`, including release binary size, Docker image
  size, startup/RSS measurements, synthetic read serialization, classifier
  throughput, package sizes, Docker smoke, and Unix pipe behavior.
- Deterministic Asupersync tests for cancellation cleanup, request quiescence,
  preview-token one-shot races, guard-before-I/O behavior, OAuth token
  redaction, and live-XE skip/pass coverage.
- Native stdio and Streamable HTTP transports with golden behavior and MCP
  conformance tests, removing the rmcp/Axum/Hyper runtime surface.
- Release automation for synchronized crates.io, GitHub release, GHCR, and MCP
  registry publication from a single version tag.
- Thin profile coverage for proxy authentication, wallet username/password
  connections, TLS DN/SNI options, application contexts, SDU, DRCP connect-string
  shaping, and edition selection during authentication.
- Bounded DBMS_OUTPUT capture for `oracle_execute` / `execute_approved`, returned
  inline as `dbms_output.lines` without writing operator files.
- Binary-level Streamable HTTP configuration for Host/Origin allowlists,
  JSON-vs-streaming responses, stateful sessions, OAuth protected-resource
  metadata, OAuth issuer/resource/scope validation, HS256 secret references,
  and native rustls TLS/mTLS.
- Native MCP resource handlers for `resources/list`,
  `resources/templates/list`, and `resources/read`; static capability/tool
  resources resolve directly, while schema/object resource reads route through
  the same guarded dispatch path as the read tools.
- Native MCP prompt handlers for the built-in expert playbook catalog via
  `prompts/list` and `prompts/get`.
- Explicit MCP tool titles and advisory annotations for every advertised tool,
  including read-only, destructive, idempotent, and open-world hints.
- MCP `outputSchema` declarations for `oracle_query`, the `query` alias, and
  `oracle_explain_plan`, with the query schema preserving Oracle NUMBER as a
  lossless string by default.

### Changed

- Live Oracle access now uses the pure-Rust thin `oracledb` 0.2.2 driver by
  default.
  The runtime no longer requires Oracle Instant Client, ODPI-C, r2d2, or a C
  Oracle connectivity library.
- Query serialization now materializes thin LOB locators, REF CURSOR cells, and
  implicit result sets under the existing response-size caps.
- Profile `statement_cache_size` now reaches the thin driver's bounded
  per-connection statement cache instead of being metadata-only.
- The workspace is pinned to `nightly-2026-05-11`; stable/MSRV claims were
  removed because the thin-native Asupersync/oracledb stack is nightly-bound.
- Docker images are thin-driver images and do not redistribute Oracle Instant
  Client.
- CLI stdout emission is fallible, so large JSON commands such as
  `oraclemcp capabilities | head -c 1200` exit cleanly instead of printing a
  Rust broken-pipe panic.

### Security

- CI now hard-fails if forbidden production dependencies return: Tokio,
  asupersync-tokio-compat, rmcp, Axum, Hyper, `oracle`, ODPI-C, r2d2, reqwest,
  async-std, smol, or related removed crate families.
- HTTP OAuth scope validation is enforced at dispatch so bearer-token scopes can
  only lower effective authority and never raise profile/session ceilings.
- `oraclemcp serve --listen` now starts only with configured OAuth enforcement
  or explicit `--allow-no-auth`; native rustls TLS/mTLS is served when
  `[http.tls]` or `--tls-*` material is configured. Server-only TLS encrypts
  the transport but does not replace OAuth or mTLS client-certificate
  authentication.

## [0.2.1] — 2026-06-15

This release turns the read-only preview into a full safe-by-default Oracle MCP
server: connection profiles, a complete read surface, a profile-gated write
path, operator-defined custom tools, and compatibility aliases for older Oracle
MCP clients.

### Added

- **Connection profile system** — layered `profiles.toml` with `default_profile`,
  profile inheritance via `base`, `env:`/`literal:` credential references, an
  immutable `max_level` ceiling with a `default_level` starting point, optional
  `pool`/`oci` settings, and `read_only_standby`. Agents can list profiles
  (`oracle_list_profiles`) and reconnect a running server with
  `oracle_switch_profile`; a failed switch leaves the current connection in
  place.
- **Session identity and local session policy** — per-profile
  `session_identity` (module, action, client identifier, driver name, …),
  allowlisted `login_statements`/`login_script` (`ALTER SESSION SET ...` only),
  and `trusted_session_statements` as a profile-owner escape hatch for local
  initialization (`DBMS_APPLICATION_INFO`, application contexts, `DBMS_OUTPUT`).
  None of these are ever accepted from agent tool calls.
- **Full read tool surface** — `oracle_get_source`, `oracle_sample_rows`,
  `oracle_read_clob`, `oracle_describe_index`, `oracle_describe_trigger`,
  `oracle_describe_view`, constraint metadata in `oracle_describe`,
  `oracle_list_schemas`, `oracle_plscope_inspect`, and owner/type/`name_like`
  filters on `oracle_schema_inspect` and `oracle_search_source`.
- **Profile-gated write path** — `oracle_preview_sql` (classify without
  executing, reporting whether SQL is read-only, needs a profile-permitted
  step-up, or exceeds the ceiling); `oracle_execute` (one non-read statement,
  rollback-by-default for DML, confirmation token required before any commit);
  `oracle_create_or_replace`; `oracle_patch_source` plus the `patch_package`/
  `patch_view` aliases (exact `old_text`→`new_text` patches, re-fetched and
  re-confirmed at execute); `oracle_compile_object` (with `plscope`/`warnings`);
  `deploy_ddl`; and `oracle_set_session_level` for explicit, bounded session
  elevation within the profile ceiling.
- **Operator-defined read-only custom tools** — environment-specific read
  helpers from `tools.d/*.toml` with named binds, loaded only when the
  classifier proves them `READ_ONLY`, with optional HMAC signing
  (`sign-tool`, `ORACLEMCP_CUSTOM_TOOLS_HMAC_KEY`) required on protected
  profiles.
- **Compatibility aliases** for older/shorter Oracle MCP clients
  (`current_database`, `switch_database`, `enable_writes`, `disable_writes`,
  `query`, `preview_sql`, `execute_approved`, `compile_object`,
  `compile_with_warnings`, `create_or_replace`, `deploy_ddl`, `patch_package`,
  `patch_view`, `read_patch_preview`, `list_objects`, `list_schemas`,
  `get_schema`, `describe_*`, `get_ddl`, `get_object_source`, `get_errors`,
  `get_clob`), all routing through the same classifier, validation, and gates.
- **CLI** — `doctor` (offline self-test plus optional live connectivity/role/
  privilege checks), `profiles` (configured profile names and non-secret
  metadata), and `robot-docs` (compact in-binary guide for agents).

### Changed

- Omitted MCP tool arguments (`null`) are now treated as an empty object, so
  zero-arg and all-optional tools no longer reject `null` argument payloads.

### Fixed

- `OracleConnectOptions`’ `Debug` output now redacts credentials instead of
  printing them.

### Security

- Confirmation tokens are now keyed HMAC tokens rather than guessable
  identifiers, hardening the preview-to-commit handshake.
- The patch body-override marker scan is tokenizer-based and resistant to
  comment-wedge evasion, so a crafted comment can no longer smuggle a body
  override past the check.
- The Streamable HTTP transport (`--listen`) is now fail-closed: it refuses to
  start without `--allow-no-auth`, and refuses non-loopback binds unless
  `ORACLEMCP_HTTP_ALLOW_REMOTE=1` is set.

## [0.1.0] — 2026-06-08

Initial public release of `oraclemcp` — an unofficial, engine-free,
safe-by-default Oracle Database [MCP](https://modelcontextprotocol.io) server in
pure Rust. (Not affiliated with Oracle Corporation.)

### Added

- **`oraclemcp` binary** — a Model Context Protocol server exposing a read-only
  Oracle database tool surface over **stdio** (default) and **Streamable HTTP**
  (`--listen`). CLI: `serve`, `info`, `doctor`, `capabilities`, with a global
  `--robot-json`.
- **Seven read-only tools** — `oracle_query`, `oracle_schema_inspect`,
  `oracle_describe`, `oracle_get_ddl`, `oracle_compile_errors`,
  `oracle_search_source`, `oracle_explain_plan` — plus the zero-arg
  `oracle_capabilities` discovery tool.
- **Fail-closed SQL guard** — every raw statement (`oracle_query`,
  `oracle_explain_plan`) is classified before it can reach Oracle; only
  statements proven `READ_ONLY` run. Writes, DDL/DCL, and forbidden constructs
  (multi-statement batches, string-concat dynamic SQL, unproven function calls
  in a SELECT) are refused with a structured `OperatingLevelTooLow` /
  `ForbiddenStatement` envelope and a suggested safe alternative.
- **Agent-first UX** — per-tool JSON Schemas, structured `ErrorEnvelope`s with
  machine-stable classes, fuzzy suggestions, and next-step hints; an offline
  build degrades to a `RuntimeStateRequired` contract instead of crashing.
- **Engine-free crate family** (all `#![forbid(unsafe_code)]`):
  `oraclemcp-error`, `oraclemcp-telemetry`, `oraclemcp-audit`,
  `oraclemcp-guard`, `oraclemcp-config`, `oraclemcp-db`, `oraclemcp-auth`,
  `oraclemcp-core` — a one-way dependency DAG that imports no PL/SQL analysis
  engine.
- **Live database access** behind the opt-in `live-db` feature (ODPI-C via the
  `oracle` crate / Oracle Instant Client). The default build is fully offline
  with no native dependencies.

### Security

- The classifier is whitespace-, comment-, quote-, and batch-aware and fails
  closed on desynchronized multi-statement input. It carries a differential
  adversarial corpus (run in CI) and a `cargo-fuzz` target.

[0.6.6]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.6.6
[0.6.5]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.6.5
[0.6.4]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.6.4
[0.6.3]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.6.3
[0.6.2]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.6.2
[0.6.1]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.6.1
[0.6.0]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.6.0
[0.4.1]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.4.1
[0.4.0]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.4.0
[0.3.0]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.3.0
[0.2.1]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.2.1
[0.1.0]: https://github.com/MuhDur/oraclemcp/releases/tag/v0.1.0
