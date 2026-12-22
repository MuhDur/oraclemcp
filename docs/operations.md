# Operating oraclemcp

Operator-facing deployment and hardening guide for the `oraclemcp` server. It
covers containerized deployment, a least-privilege read-only Oracle account, the
network posture, and a start/stop/drain runbook.

`oraclemcp` is **governed and least-privilege**: a fail-closed SQL classifier in
front of an explicit operating-level ladder
`READ_ONLY < READ_WRITE < DDL < ADMIN`. It is **read-only by default**, but it
is *escalation-capable* up to `ADMIN` through a single-use confirmation-grant
step-up that is TTL-bounded and capped by each profile's `max_level`. Every
privileged action lands in a hash-chained, HMAC-signed audit log. Plan your
deployment around that model: the guarantees below come from how you configure
the profile ceiling and the database account, not from the binary being
incapable of writing.

> See also: [`hardening.md`](hardening.md) for the security-checklist view of
> the same controls, and the project [`README.md`](../README.md) for the full
> tool surface and profile schema.

## Shared broker diagnostics

The per-state-root broker detaches all three standard streams from its launcher.
Its redacted JSON diagnostics go to `broker-diagnostics.0.jsonl`,
`broker-diagnostics.1.jsonl`, and `broker-diagnostics.2.jsonl` under the service
state root (`$XDG_STATE_HOME/oraclemcp`, normally `~/.local/state/oraclemcp` on
Linux). The same XDG_STATE_HOME/HOME resolution applies on other platforms.
These files are separate from the signed audit log.

Each slot holds at most 512 KiB; rotation overwrites the next slot, retaining
at most 1.5 MiB. Events carry timestamps; slot numbers are cyclic rather than
chronological. Files are private (0600 on Unix), and links are refused. `RUST_LOG`
controls diagnostic verbosity; the normal redaction and optional OTLP exporter
still apply. Launcher startup status and typed refusals remain on its own stderr.

Request threads enqueue diagnostics without waiting for disk or a client pipe.
The queue holds at most 64 events of at most 16 KiB each. If it fills, the sink
fails, or an event exceeds that limit, diagnostics are dropped; when writing
resumes after queue pressure eases, a warning reports the number dropped. A disk
write failure disables the diagnostic worker until broker restart. Diagnostic loss
never substitutes for or changes the authoritative audit record. A stalled MCP host that keeps
stderr open without reading cannot block the shared broker or sibling clients.

## Field round after an install

Run the installed binary's read-only field round against a configured profile:

```sh
oraclemcp selftest --profile production-readonly --json --issue-draft ./selftest-drafts
```

`selftest` derives an immutable `READ_ONLY` ceiling even when the selected
profile permits administration. It drives the served stdio transport, classifies
every advertised tool, and writes only sanitized local issue drafts. Exit `0`
means clean, `2` means a defect, and `3` means environment findings only.

## Refusal catalogue

The following table is generated from the server's closed error and refusal
vocabularies. It names only guarded next actions; it never suggests bypassing
the classifier or policy.

<!-- generated:refusals -->
| Kind | Wire name | Meaning | Typical cause | Safe next action | Suggested tool |
| --- | --- | --- | --- | --- | --- |
| error class | `AT_CAPACITY` | service lane or connection capacity is exhausted | bounded service admission limit | wait for the advertised retry interval, then retry the idempotent request | `—` |
| error class | `BUSY` | admission control is temporarily busy | bounded service admission limit | wait for the advertised retry interval, then retry the idempotent request | `—` |
| error class | `CHALLENGE_REQUIRED` | operator confirmation has not completed | required step-up task is pending | complete the required operator confirmation before retrying | `oracle_set_session_level` |
| error class | `CONNECTION_FAILED` | Oracle connection could not be established or was lost | network, credentials, or unavailable database | connect a configured profile, then retry the read once | `oracle_connect` |
| error class | `CUSTOM_TOOL_QUARANTINED` | custom package tool is quarantined | the activated catalog proof changed or became unavailable | Restore the catalog proof and reload the signed tool definition. | `—` |
| error class | `FLASHBACK_CAPABILITY_UNAVAILABLE` | database lacks required DBMS_FLASHBACK capability | selected database/version lacks DBMS_FLASHBACK | use a profile/database with DBMS_FLASHBACK support; do not substitute a current read | `—` |
| error class | `FLASHBACK_DEFINITION_CHANGED` | flashback crossed a definition change | object definition changed after requested point | use a snapshot before the definition change or query the current definition | `—` |
| error class | `FLASHBACK_NOT_FLASHBACKABLE` | object or route cannot serve flashback query | remote or unsupported flashback object | query a local flashback-capable object without a database link | `—` |
| error class | `FLASHBACK_RETENTION_EXCEEDED` | requested flashback point is outside retention | requested history is older than retained undo | choose a newer SCN or timestamp, or narrow the requested history | `—` |
| error class | `FORBIDDEN_STATEMENT` | fail-closed guard refused the statement | unprovable side effect or disallowed SQL construct | submit a provably read-only static statement or use a reviewed guarded tool | `—` |
| error class | `IMPACT_ADVISORY_UNAVAILABLE` | a required advisory impact producer is unavailable | an opted-in profile requires available advisory impact | grant the catalog privilege behind the named impact field, or have the operator set require_impact = false, then preview again | `—` |
| error class | `IMPACT_DECISIVE_TRUNCATED` | a required impact fact is incomplete | required impact collection exceeded a completeness bound | resolve the named impact field's cause and obtain complete bounded facts before requesting a fresh confirmation | `—` |
| error class | `IMPACT_DECISIVE_UNAVAILABLE` | a required impact fact is unavailable | required bounded fact collection did not produce a complete proof | resolve the named impact field's cause and obtain complete bounded facts before requesting a fresh confirmation | `—` |
| error class | `INSUFFICIENT_PRIVILEGE` | connected account lacks a required privilege | missing least-privilege Oracle grant | ask the database administrator for the least-privilege grant named by the refusal | `—` |
| error class | `INTERNAL` | unexpected sanitized server failure | sanitized unexpected server condition | stop and report the sanitized error to the operator; do not retry a write automatically | `—` |
| error class | `INVALID_ARGUMENTS` | tool arguments failed validation | request does not match the documented schema | correct the request arguments to the documented tool schema | `—` |
| error class | `LEASE_REQUIRED` | operation needs an active stateful session lease | stateful tool invoked outside a leased session | start or resume a stateful session before using this operation | `—` |
| error class | `OBJECT_NOT_FOUND` | referenced object is absent or invisible | misspelled, dropped, or privilege-hidden object | inspect the visible schema, then use an exact visible object name | `oracle_schema_inspect` |
| error class | `OPERATING_LEVEL_TOO_LOW` | session operating level is too low | read-only or lower-level session cap | request the required operating level with oracle_set_session_level; operator confirmation is required | `oracle_set_session_level` |
| error class | `POLICY_DENIED` | active profile policy denied the request | protected profile or schema policy restriction | use an object and statement allowed by the active profile policy | `—` |
| error class | `RATE_LIMITED` | this lane's preview rate is exhausted | the lane exhausted its bounded preview token bucket | wait retry_after_ms, then request a fresh preview on the same lane | `—` |
| error class | `REPREVIEW_REQUIRED` | requested action differs from its approved preview | SQL, binds, or execution modes changed after preview | preview the exact SQL, binds, and modes again before confirmation | `—` |
| error class | `REQUEST_CANCELLED` | client cancelled an in-flight request | caller cancelled before terminal completion | inspect the reported statement outcome before deciding whether a new request is safe | `—` |
| error class | `RUNTIME_STATE_REQUIRED` | operation needs unavailable live runtime state | offline invocation or disconnected profile | connect a configured profile, then retry the read once | `oracle_connect` |
| error class | `SESSION_BUSY` | the pinned session could not serve this request before its deadline | pinned-session queue wait exhausted the request's start budget | wait for the advertised retry interval, then retry the idempotent request | `—` |
| error class | `SNAPSHOT_TOO_OLD` | Oracle undo snapshot aged out | requested history is older than retained undo | choose a newer SCN or timestamp, or narrow the requested history | `—` |
| error class | `TRANSIENT` | driver classified an Oracle condition as transient | recoverable connection or package-state condition | retry this idempotent request once on a fresh connection | `—` |
| error class | `SYNTAX_ERROR` | statement is not valid SQL or PL/SQL | invalid grammar or unsupported statement form | submit one syntactically valid static SQL statement | `—` |
| error class | `TIMEOUT` | call exceeded its allowed deadline | query or operation exceeded configured time budget | narrow the request or increase an authorized timeout, then retry only if idempotent | `—` |
| reason category | `BLOCK_LISTED` | statement matches an operator block-list rule | operator-curated forbidden pattern matched | choose a statement that does not use the operator-blocked construct | `—` |
| reason category | `COST_BUDGET_EXCEEDED` | estimated read cost exceeds configured budget | optimizer estimate exceeds profile cost ceiling | add a selective predicate or lower the requested row/page limit | `—` |
| reason category | `DDL_TRIGGER_EFFECTFUL` | a DDL trigger has effects disallowed for change requests | an enabled DDL trigger writes, locks rows, or performs autonomous or transaction-control work | ask the operator to review the enabled DDL triggers, then obtain a fresh preview | `—` |
| reason category | `DDL_TRIGGER_UNKNOWN` | the complete DDL-trigger effect closure is unproven | DDL-trigger catalog visibility, valid source, predicates or whole-call effects are unavailable | restore the required DDL-trigger catalog and source proof, then obtain a fresh preview | `—` |
| reason category | `DEFAULT_NOT_BASE` | the database default edition differs from the requested base | the database default changed or the request named a different edition | inspect the database default and preview the intended branch again | `—` |
| reason category | `NONEDITIONABLE_REFUSED` | the stage targets a noneditionable object | the declaration is explicitly noneditionable or public | select a supported editioned code object | `—` |
| reason category | `CROSSEDITION_REFUSED` | the stage would create a crossedition trigger | the trigger can fire across an edition boundary | stage a trigger scoped to an editioned object or ask the operator to plan the broader migration | `—` |
| reason category | `DB_SCHEMA_TRIGGER_REFUSED` | the stage would install a database or schema trigger | the trigger event applies beyond one editioned object | stage a trigger scoped to an editioned object or ask the operator to plan the broader migration | `—` |
| reason category | `DATA_CHANGE_REFUSED` | the stage would change shared data | edition staging isolates code definitions only | use the separately governed DML workflow | `—` |
| reason category | `UNSUPPORTED_EDITION_OBJECT_KIND` | the object kind cannot be staged in a change request | the submitted target is outside the supported editionable object kinds | select a supported editioned code object | `—` |
| reason category | `BECAME_NONEDITIONED` | the target cannot be independently actualized in the child edition | the catalog identified a shared target or table dependency | inspect editionability and noneditioned dependents before staging again | `—` |
| reason category | `DYNAMIC_SQL` | dynamic SQL or side-effecting API was detected | EXECUTE IMMEDIATE, DBMS_SQL, UTL, scheduler, or string-built SQL | submit static SQL; put required logic in an operator-reviewed package tool | `—` |
| reason category | `EDITION_CR_CONFLICT` | an edition child or an active PDB change request already exists | the requested parent already has a child or the PDB already has an open request | inspect the existing request and its parent edition | `—` |
| reason category | `EDITION_CR_LEVEL` | the authorized operating level is below DDL | the profile ceiling, current elevation or OAuth scope excludes DDL | use a profile and session authorized for DDL | `—` |
| reason category | `EDITION_CR_NOT_ENABLED` | edition change requests are disabled on this profile | the current profile configuration has no edition change-request opt-in | select an operator-approved development profile with edition change requests enabled | `—` |
| reason category | `EDITION_CR_PROTECTED` | a protected profile cannot execute edition DDL | the selected profile is protected | select an operator-approved development profile with edition change requests enabled | `—` |
| reason category | `EDITIONS_NOT_ENABLED` | edition support is not proven for object/schema | schema/object EBR capability was not established | ask the database administrator to enable editions for the exact schema and object type | `—` |
| reason category | `MULTI_STATEMENT_BATCH` | more than one top-level statement was supplied | semicolon-separated or trailing top-level SQL | submit each statement separately through the guarded tool | `—` |
| reason category | `NOT_EDITIONABLE` | edition workflow targets shared table or data state | table or data change was proposed for an edition | stage only editionable views or PL/SQL units; plan table and data changes separately | `—` |
| reason category | `ONE_CHILD_EDITION` | edition parent already has a child | existing or in-flight child would cause ORA-38807 | retire or merge the existing child before proposing the next linear edition | `—` |
| reason category | `OPERATOR_ONLY_STATEMENT` | operation belongs to authenticated operator workflow | database-wide default-edition action | use the authenticated operator workflow; never submit this as agent SQL | `—` |
| reason category | `OTHER` | structured cause has no narrower category | no more specific structured cause was supplied | inspect the structured refusal reason and choose a documented guarded tool | `—` |
| reason category | `PARSE_CALLBACK_UNPROVEN` | candidate compile-time callback closure is unproven | static SQL parsing, callback effects or required catalog visibility is unknown | use fully parsed source and obtain a complete effect-free parse-callback proof before compiling | `—` |
| reason category | `PL_SQL_BLOCK` | inline PL/SQL cannot be safely analysed | benign-looking inline procedural block remains unprovable | use pure static SQL or an operator-reviewed package tool instead of an inline PL/SQL block | `—` |
| reason category | `POLICY_DENIED` | active SQL policy denied the statement | Arc N profile SQL restriction | use an object and statement allowed by the active profile policy | `—` |
| reason category | `PROTECTED_BY_OLS` | Oracle Label Security policy protects the relation | protected-relation access lacks an approved policy path | use a profile authorized for the protected relation or ask the policy owner for a safe access path | `—` |
| reason category | `PROTECTED_BY_RAS` | Real Application Security policy protects the relation | protected-relation access lacks an approved policy path | use a profile authorized for the protected relation or ask the policy owner for a safe access path | `—` |
| reason category | `PROTECTED_BY_REDACTION` | Data Redaction policy protects the relation | protected-relation access lacks an approved policy path | use a profile authorized for the protected relation or ask the policy owner for a safe access path | `—` |
| reason category | `REQUIRES_HIGHER_LEVEL` | statement needs a higher operating level | write, DDL, or DCL exceeds current session cap | request the required operating level with oracle_set_session_level | `—` |
| reason category | `SECURITY_FEATURE_VISIBILITY_UNKNOWN` | required security catalog evidence is unavailable | least-privilege catalog read could not prove policy status | ask the administrator to grant the minimum security-catalog visibility needed for proof | `—` |
| reason category | `STAGING_LANE_UNAVAILABLE` | a separate child-edition lane is unavailable | capacity, authentication or the current-edition assertion failed | resolve staging connection or capacity availability, then retry oracle_change_request | `—` |
| reason category | `TRANSACTION_CONTROL` | caller attempted server-owned transaction control | COMMIT, ROLLBACK, SAVEPOINT, or SET TRANSACTION | let the server own transaction control; remove COMMIT, ROLLBACK, SAVEPOINT, and SET TRANSACTION | `—` |
| reason category | `UNBALANCED_BLOCK` | block delimiters or literals do not lex cleanly | unterminated literal or BEGIN/END desynchronization | correct the block delimiters and literals, then submit one static statement | `—` |
| reason category | `UNPROVEN_SIDE_EFFECT` | read-only closure could not be proven | function, view, or base object proof is incomplete | use only relations and functions whose read-only closure can be proven | `—` |
| reason category | `USE_CHANGE_REQUEST` | editionable code must use a change request | ordinary tools attempted edition selection or editionable DDL on an opted-in profile | use oracle_change_request to stage and verify code in a dedicated child-edition lane | `—` |
<!-- /generated:refusals -->

---

## 1. The pinned nightly toolchain is build-time-only

`oraclemcp` keeps `nightly-2026-05-11` as its default and release toolchain.
Linux and macOS also check, test and package on stable Rust. This checkout
resolves **asupersync 0.3.9** with default features disabled in both server and
driver; its optional `nightly-outcome-try` feature must remain absent.
The `oraclemcp-driver-cx` 0.10.0 driver's own source is stable-clean.
Windows still needs nightly for `windows_by_handle` in both `oraclemcp-core`
and `oraclemcp-audit` (link counts and volume/file identity).
[`toolchain.md`](toolchain.md) §1 describes the enforced feature graph.

**This is invisible at runtime.** Once compiled, `oraclemcp` is an ordinary
native binary. The toolchain pin matters only when you build the binary or image
yourself; it does **not** affect operators who run the shipped binary or the
published container image:

- You do **not** install a Rust toolchain to *run* `oraclemcp`.
- The shipped binary has no dependency on `rustc`, `cargo`, or any nightly
  feature flag; nightly features are a compile-time concern that the optimizer
  has already resolved.
- The published image at `ghcr.io/muhdur/oraclemcp` ships only the compiled
  binary in its runtime stage — no Rust toolchain, no build tools.
- Building from crates.io requires the pinned toolchain. The released binary
  and container image are available for operators who want to skip the build.

In short: nightly is a property of *building* oraclemcp, not of *running* it.

### Building from crates.io

Install the pinned toolchain with `rustup toolchain install nightly-2026-05-11`.
On Linux or macOS, run `bash ./install.sh --source` from the directory containing
the installer. It runs Cargo with `--locked` and appends the serial
`curve25519-dalek` backend to the caller's effective compiler flags.
Use `--source --force` to rebuild an already-installed version with the mitigation.
This also works when the installer is outside the source checkout. Registry
installs do not inherit the repository's Cargo configuration. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)

For a native Windows source install, run this PowerShell command. It adds the
same flag to the child Cargo process. Cargo gives `CARGO_ENCODED_RUSTFLAGS`
precedence over `RUSTFLAGS` and uses ASCII 31 to separate its arguments.

```powershell
$cargo = New-Object System.Diagnostics.ProcessStartInfo
$cargo.FileName = 'cargo'
$cargo.Arguments = '+nightly-2026-05-11 install --locked --force oraclemcp'
$cargo.UseShellExecute = $false
$name = 'RUSTFLAGS'
$separator = ' '
if ($cargo.EnvironmentVariables.ContainsKey('CARGO_ENCODED_RUSTFLAGS')) {
    $name = 'CARGO_ENCODED_RUSTFLAGS'
    $separator = [char]31
}
$flags = $cargo.EnvironmentVariables[$name]
$nextIsCfg = $false
foreach ($flag in ([string]$flags).Split([char]$separator)) {
    if ($name -eq 'RUSTFLAGS') {
        $flag = $flag.Trim()
        if (!$flag) { continue }
    }
    if ($nextIsCfg) { $cfg = $flag; $nextIsCfg = $false }
    elseif ($flag -ceq '--cfg') { $nextIsCfg = $true; continue }
    elseif ($flag -clike '--cfg=*') { $cfg = $flag.Substring(6) }
    else { continue }
    if ($cfg -cmatch '^\s*(r#)?curve25519_dalek_backend(\W|$)' -and
        $cfg -cnotmatch '^\s*(r#)?curve25519_dalek_backend\s*=\s*"serial"\s*$') {
        throw "$name selects a conflicting curve25519-dalek backend. Source installs require serial."
    }
}
if ($flags) { $flags += $separator }
$cargo.EnvironmentVariables[$name] = $flags + '--cfg=curve25519_dalek_backend="serial"'
$install = [System.Diagnostics.Process]::Start($cargo)
$install.WaitForExit()
if ($install.ExitCode -ne 0) { throw "cargo install exited with code $($install.ExitCode)" }
```

---

## 2. Containerized deployment

### Docker

The published image is `ghcr.io/muhdur/oraclemcp`. It is a multi-stage build: a
digest-pinned `oraclelinux:9` builder compiles the binary with the pinned nightly
toolchain, and the runtime stage is a clean digest-pinned `oraclelinux:9`
carrying only `/usr/local/bin/oraclemcp`. The pure-Rust thin
`oraclemcp-driver-cx` driver is compiled in,
so the image does **not** redistribute or require Oracle Instant Client, ODPI-C,
`libclntsh`, or a C toolchain at runtime.

The default entrypoint serves MCP over stdio:

```sh
# Tool surface only — no database. Safe to inspect anywhere.
docker run -i --rm ghcr.io/muhdur/oraclemcp:latest

# Against a configured profile. Keep the host config private to your account,
# give the container a private persistent state directory, and run as that same
# non-root numeric identity so both bind mounts retain their secure host modes.
if [ "$(id -u)" -eq 0 ]; then
  printf '%s\n' 'Refusing to run oraclemcp as root.' >&2
else
  container_state="${XDG_STATE_HOME:-$HOME/.local/state}/oraclemcp-container"
  mkdir -p "$container_state" &&
    chmod 0700 "$container_state" &&
    docker run -i --rm --user "$(id -u):$(id -g)" \
      -v "$HOME/.config/oraclemcp:/home/oraclemcp/.config/oraclemcp:ro" \
      -v "$container_state:/home/oraclemcp/.local/state/oraclemcp" \
      -e ORACLE_APP_PASSWORD \
      ghcr.io/muhdur/oraclemcp:latest
fi
```

The image defaults to the fixed unprivileged identity `10001:10001`. Its only
application-owned writable directories are
`/home/oraclemcp/.config/oraclemcp` and
`/home/oraclemcp/.local/state/oraclemcp`; mount persistent state at the latter
path when the server must retain audit and service state across containers. The
bind-mount example deliberately overrides the process identity with the
invoking non-root Linux UID/GID. That keeps a host config with mode `0700` and
profiles with mode `0600` private but readable, while making the private state
mount writable. Do not use that override from a root account. Keep database
passwords and tokens in environment variables; profiles should contain only
their `credential_ref` names.

`--allow-no-auth` is baked into the default `CMD` because, over stdio, the
trusted peer is the parent process that launched the container. The flag also
allows an HTTP listener to start without configured authentication, so for HTTP
it is only an explicit local-development opt-in; non-loopback HTTP still needs
the separate remote-bind opt-in (see §4).

To verify what you are about to run before wiring it into a client:

```sh
docker run -i --rm ghcr.io/muhdur/oraclemcp:latest info       # version, tools, transports
docker run -i --rm ghcr.io/muhdur/oraclemcp:latest --json doctor
```

The single image includes PL/SQL intelligence by default. It does not need a
database connection to start, list capabilities, or expose the offline
`oracle_plsql_parse`, `oracle_plsql_analyze`, `oracle_plsql_lineage`,
`oracle_plsql_sast`, and `oracle_plsql_doc` tools. The dashboard Workbench IDE
panel uses the same static action route for parse, project analysis, lineage,
SAST, docs, and source-only impact checks. Live snapshot and blast radius tools
still need a configured profile and are not exposed through the browser
Workbench action allowlist.

```sh
# The regular release image includes the engine.
docker run -i --rm ghcr.io/muhdur/oraclemcp:<version> --json info

# Build and run the same single runtime locally.
docker buildx build --load -t oraclemcp:local .
docker run -i --rm oraclemcp:local --json info
```

Pin to an immutable 0.9.0 tag (`:0.9.0`), not `:latest`, in any non-interactive
deployment, and verify the image digest against the release. The exact
verification commands — SBOM, provenance, and signatures for both the binaries
and the image — are in [§6](#6-verifying-release-artifacts-sbom-provenance-signatures).

### Kubernetes (sketch)

The HTTP transport (`serve --listen`) is what you deploy under Kubernetes. A
minimal Deployment, with credentials and the profiles config supplied as a
Secret and a ConfigMap:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oraclemcp
spec:
  replicas: 2
  selector:
    matchLabels: { app: oraclemcp }
  template:
    metadata:
      labels: { app: oraclemcp }
    spec:
      terminationGracePeriodSeconds: 45   # allow the drain in §5 to complete
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
      containers:
        - name: oraclemcp
          image: ghcr.io/muhdur/oraclemcp:X.Y.Z   # pin an immutable released version, not :latest
          args:
            - serve
            - --listen
            - 0.0.0.0:7070
            # OAuth flags or an [http.oauth] block in the mounted config make
            # this fail-closed listener start; otherwise it refuses to bind.
            - --oauth-resource
            - https://oraclemcp.internal/mcp
            - --oauth-issuer
            - https://issuer.example.com
            - --oauth-required-scope
            - oracle:read
            - --oauth-hs256-secret-ref
            - env:ORACLEMCP_OAUTH_HS256_SECRET
            - --http-allowed-host
            - oraclemcp.internal
          env:
            # A non-loopback bind (0.0.0.0) requires this opt-in.
            - { name: ORACLEMCP_HTTP_ALLOW_REMOTE, value: "1" }
            - name: ORACLE_APP_PASSWORD
              valueFrom: { secretKeyRef: { name: oraclemcp-db, key: password } }
            - name: ORACLEMCP_OAUTH_HS256_SECRET
              valueFrom: { secretKeyRef: { name: oraclemcp-oauth, key: hs256 } }
            - name: ORACLEMCP_AUDIT_KEY
              valueFrom: { secretKeyRef: { name: oraclemcp-audit, key: hmac } }
          ports:
            - { name: mcp, containerPort: 7070 }
          volumeMounts:
            - name: config
              mountPath: /home/oraclemcp/.config/oraclemcp
              readOnly: true
            - name: state
              # Durable write intents live under $XDG_STATE_HOME/oraclemcp.
              # Keep this persistent for in-doubt recovery across replacements.
              mountPath: /home/oraclemcp/.local/state/oraclemcp
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"] }
          # readiness/liveness probes target /readyz and /healthz. The health
          # STATE and report shape ship today in oraclemcp-telemetry; mounting
          # them as HTTP endpoints on the listener is bead D1
          # (oraclemcp-040-epic-wp-d-1il.4) and may be PLANNED in your build —
          # confirm `curl http://127.0.0.1:7070/healthz` returns 200 before
          # relying on these probes.
          readinessProbe:
            httpGet: { path: /readyz, port: mcp }
            periodSeconds: 5
          livenessProbe:
            httpGet: { path: /healthz, port: mcp }
            periodSeconds: 10
      volumes:
        - name: config
          configMap: { name: oraclemcp-profiles }
        - name: state
          persistentVolumeClaim: { claimName: oraclemcp-state }
```

Probe semantics, once the endpoints are mounted:

- `/healthz` (**liveness**) is 200 while the process is up, 503 only when the
  process is down. A failed Oracle round trip does **not** flip liveness — that
  would cause needless restarts on transient DB blips.
- `/readyz` (**readiness**) is 200 only when a background DB-reachability probe
  succeeds *and* the server is not shutting down. On `SIGTERM` it flips to 503
  immediately so the load balancer drains in-flight traffic before the pod exits.

**`/readyz` returning HTTP 503 without a live database is correct behavior**, not
a misconfiguration or a broken install. Readiness means “safe to send *new* MCP
traffic that needs Oracle,” not “the process failed.” Typical cases that
correctly yield **503**:

- Oracle is down, unreachable, or credentials/TNS/wallet resolution fails.
- The server has started but the readiness pinger has not yet observed a
  successful `ping` (brief window right after `serve --listen`).
- Graceful shutdown: `draining` is true even if the database is still up.

The JSON body is intentionally small and secret-free, for example:

```json
{"status":"unavailable","ready":false,"db_reachable":false,"draining":false}
```

Use the fields as follows:

| Field | Meaning |
| --- | --- |
| `ready` | `true` only when both the process accepts work and `db_reachable` is true. |
| `db_reachable` | Result of the latest background pool `ping` (not a full tool call). |
| `draining` | `true` during `SIGTERM` drain; readiness stays 503 until exit. |

**Do not** point liveness probes at `/readyz` or restart the pod because Oracle
is offline — use `/healthz` for liveness and `/readyz` for readiness only.
While `/readyz` is 503, `/healthz` should still be **200** so Kubernetes (or
systemd) keeps the process running and MCP discovery can remain available; live
tool calls that need Oracle return structured errors until the DB probe recovers.
`oraclemcp doctor --online` is the operator check for *why* the DB is
unreachable; a 503 on `/readyz` alone is not a defect in the HTTP stack.

---

## 3. A least-privilege read-only Oracle account

The classifier and the per-profile operating-level ceiling are the *enforced*
control. Pair them with a database account that simply **cannot** write — that
is defense in depth, not redundancy. A fresh operator can stand up the read-only
user from this section alone.

### 3.1 Create the account and grant only what the read tools need

Connect as a DBA (or a user with the needed admin rights) and run:

```sql
-- 1. The read-only login.
CREATE USER mcp_ro IDENTIFIED BY "<choose-a-strong-secret>";

-- 2. Connect only. No CREATE TABLE / RESOURCE / unlimited tablespace.
GRANT CREATE SESSION TO mcp_ro;

-- 3. Read the data dictionary the introspection tools rely on. This powers
--    oracle_schema_inspect / oracle_get_ddl / oracle_describe* / search_source.
GRANT SELECT ANY DICTIONARY TO mcp_ro;

-- 4. Read ONLY the specific application objects the agent should see. Grant
--    object-level SELECT, never a write-implying ANY privilege.
GRANT SELECT ON app.customers TO mcp_ro;
GRANT SELECT ON app.orders    TO mcp_ro;
-- ...one GRANT SELECT per object (or use a read-only role, §3.3).
```

The read guard checks `ALL_AUDIT_POLICIES` for fine-grained audit handlers
before it runs a query over a table or view. The `SELECT ANY DICTIONARY` grant
above makes that view readable on the FREE 23ai lab. If you use narrower
dictionary grants, a DBA with authority over the SYS view must also grant
`SELECT ON SYS.ALL_AUDIT_POLICIES` to the served account. Verify with that
account using `SELECT policy_name FROM all_audit_policies WHERE ROWNUM <= 1`;
zero rows proves no handler runs.

If reads of `V$` views, such as the current locks in a DDL preview, are slow in
a pluggable database, a DBA can run
`DBMS_STATS.GATHER_FIXED_OBJECTS_STATS` in it once.

At `READ_WRITE`, a DML preview brackets its guarded row count with two SCN
reads. Each read first tries `SYS.DBMS_FLASHBACK.GET_SYSTEM_CHANGE_NUMBER`.
If the profile lacks that grant, it reads `CURRENT_SCN` from
`SYS.V_$DATABASE`. Either `EXECUTE ON SYS.DBMS_FLASHBACK` or
`SELECT ON SYS.V_$DATABASE` suffices for these SCN reads. The dictionary
privilege above covers the view. If neither source is available, the preview
refuses confirmation with `rows/flashback_capability_unavailable`.
Explicit AS-OF replay needs the package grant.

A write-capable profile needs the same dictionary grant. Before a
`READ_WRITE` DML preview or `oracle_execute` call, the server collects the
statement's mutation-effect closure from SYS-owned views: triggers, incoming
foreign keys (`DBA_CONSTRAINTS`, `DBA_CONS_COLUMNS`), FGA policies
(`ALL_AUDIT_POLICIES`), VPD, RAS (`ALL_XS_APPLIED_POLICIES`), Data Redaction
(`REDACTION_POLICIES`), installed options (`V_$OPTION`), indexes and
materialized-view logs. The closure is decisive: if any of these reads fails
(`ORA-00942`), the write is refused before execution with
`IMPACT_DECISIVE_UNAVAILABLE` (`mutation_effect_closure`,
`catalog_unavailable`), and the message names the unreadable views. With
narrower dictionary grants, grant `SELECT` on each named view instead.

When the account cannot read the view (`ORA-00942` or `ORA-01031`), the guard
cannot prove that no FGA handler runs, but it has not seen one either (R36).
By default such a read is **admitted**: the result carries
`"fga_evidence": "unavailable"`, a signed `fga_evidence_unavailable` audit
record is chained before the read runs, and `oraclemcp doctor --online` check
18, "FGA catalog visibility", warns with `fga_catalog_unreadable` (naming the
ORA code) and prints this grant as its fix. Set `require_fga_evidence = true`
on a profile to refuse those reads instead with `fga_evidence_unknown`; doctor
then reports the check as a failure. A table with a proven FGA handler is
refused either way, and any other failure of the catalog query (a lost
session, a cancelled call) still refuses with `fga_evidence_unknown`.

### 3.2 OLS, RAS, and Data Redaction visibility

`oracle_query` and other relation reads check Oracle Label Security, Real
Application Security, and Data Redaction evidence for every resolved relation.
A proven policy always refuses with its typed `protected_by_*` reason. When an
ordinary account cannot read one of the evidence sources, the default profile
admits the otherwise safe read and returns
`security_feature_evidence: "unavailable"` with keyed relation and feature
details. The server records a separate signed audit marker before executing the
read, and `oraclemcp doctor --online` warns about the missing catalog visibility.

Set `require_security_feature_evidence = true` to refuse reads when any of these
catalog sources are unavailable. `protected = true` profiles imply this strict
setting. This control reports evidence visibility; it does not emulate the
filtering behavior of OLS, RAS, or Data Redaction.

Optimizer hard-parse evidence has a separate R36 policy. Before EXPLAIN or a
decisive `max_query_cost` estimate, the server probes callback and policy
catalogs for every resolved relation and callable. A privilege-denied probe is
recorded while the remaining probes continue; any readable positive evidence
still refuses. When no readable probe finds a callback, the default may admit
with a `verification_observations` field and a separate readable
`hard_parse_evidence_unavailable` audit record. The doctor reports check 19,
"Hard-parse evidence policy", as WARN only when an online probe finds an
installed evidence catalog unreadable; absent optional OLS/RAS catalogs do not
warn. Setting `require_hard_parse_evidence = true` restores refusal when
hard-parse or PLAN_TABLE verification is incomplete. If `EXPLAIN` cost
estimation hits `ORA-01456` inside a READ_ONLY transaction, a non-strict
profile admits the routine read with the
`cost_unavailable_read_only_txn` observation and a separate
`query_cost_unavailable` audit record. A strict profile refuses; cumulative
query-cost budgets also refuse because they cannot reserve an unestimated cost.
A configured
`explain_plan_table` whose verification is denied for lack of privilege uses
the fixed SYS plan table only with an explicit
`configured_plan_table_unavailable_sys_fallback` observation.

Grant **no** write-implying system privileges. Specifically avoid:
`CREATE TABLE`, `CREATE ANY TABLE`, `INSERT/UPDATE/DELETE ANY TABLE`,
`CREATE/ALTER ANY PROCEDURE`, `CREATE/DROP ANY ...`, `ALTER SYSTEM`,
`ALTER DATABASE`, `UNLIMITED TABLESPACE`, and the `DBA`/`RESOURCE` roles.

### 3.2 Prefer proxy authentication (preserves identity in the audit trail)

A proxy user lets several agents share one connecting account while each agent's
individual identity is preserved end to end. Connect as a low-privilege proxy
that authenticates, then proxies through to the read-only target:

```sql
CREATE USER mcp_proxy IDENTIFIED BY "<proxy-secret>";
GRANT CREATE SESSION TO mcp_proxy;

-- Let the proxy connect AS the read-only target, but only via proxy auth.
ALTER USER mcp_ro GRANT CONNECT THROUGH mcp_proxy;
```

Then in the profile, set `[profiles.proxy_auth]` with `proxy_user = "mcp_proxy"`
and `target_schema = "mcp_ro"` (see the README profile schema). The
`credential_ref` then belongs to the proxy.

### 3.3 Optional: a reusable read-only role

If you read many objects, bundle the object grants into a role instead of
listing each grant on the user:

```sql
CREATE ROLE mcp_read_only;
GRANT SELECT ON app.customers TO mcp_read_only;
GRANT SELECT ON app.orders    TO mcp_read_only;
-- ...
GRANT mcp_read_only TO mcp_ro;
```

Keep the role free of any write-implying privilege; it should contain only
`SELECT` object grants (and optionally `SELECT ANY DICTIONARY` if you centralize
dictionary access there). Roles are not active under some `SET ROLE`/definer's
rights paths, so `SELECT ANY DICTIONARY` is often cleaner as a direct grant.

### 3.4 Pin the profile to the account's true capability

In `~/.config/oraclemcp/profiles.toml`, the profile for this account should
keep both the ceiling and the starting level at `READ_ONLY`:

```toml
[[profiles]]
name = "db_ro"
description = "Read-only production database"
connect_string = "db.internal:1521/APPPDB"
username = "MCP_RO"
credential_ref = "env:ORACLE_APP_PASSWORD"
max_level = "READ_ONLY"       # immutable ceiling — escalation can never exceed this
default_level = "READ_ONLY"   # starting session level
require_signed_tools = true   # operator-defined custom tools must be HMAC-signed
```

When signed custom tools are enabled, provision
`ORACLEMCP_CUSTOM_TOOLS_HMAC_KEY` with at least 32 bytes of randomly generated
key material.

With `max_level = "READ_ONLY"`, `oracle_set_session_level`/`enable_writes` can
never elevate this profile, and write/DDL/admin work stays blocked regardless of
any client request or OAuth scope. Mark a physical standby with
`read_only_standby = true` to pin it the same way regardless of `max_level`.

### 3.5 Verify the posture from the database's own view

```sh
oraclemcp --json doctor --online --profile db_ro
```

Doctor's **Write posture** check (check 11) reads the session's own
`SESSION_PRIVS` over a live connection and reports a read-only posture when the
principal holds no write-implying system privilege — or **warns**, naming the
offending privileges, if the account can in fact write. Treat any warning here
as a finding: tighten the grants until doctor reports a clean read-only posture.
Doctor output is redaction-safe (it omits connect strings, usernames,
credential refs, passwords, wallet paths, and server DNs) and safe to paste into
an agent session.

---

Live PL/SQL catalog extraction tries the bounded `ALL_TAB_COLS.DATA_DEFAULT_VC`
projection first. If Oracle reports ORA-00904 for that column (as on XE18 and
XE21), extraction retries a fixed projection with null default text and emits
`catalog-column-defaults-unavailable`. Column types and virtual/hidden flags
remain available, but default and virtual-column expressions are unavailable.
The legacy path never reads LONG `DATA_DEFAULT` as complete source. Other query
errors propagate without this fallback.

## 4. Network posture

The stdio transport talks to a single trusted parent process and has no network
surface. Everything below concerns the HTTP transport (`serve --listen`).

- **Fail-closed start.** The HTTP listener starts **only** when service-owned
  per-client credentials, OAuth bearer enforcement, mTLS client-certificate
  verification, or `--allow-no-auth` is explicitly supplied. With none of
  those, it refuses to bind. `--allow-no-auth` is for local development only;
  it permits an unauthenticated listener, rather than applying stdio's
  parent-process trust boundary to HTTP.
- **Loopback by default.** A non-loopback bind (anything other than
  `127.0.0.1`/`::1`) is refused unless `ORACLEMCP_HTTP_ALLOW_REMOTE=1` is set.
  This is a deliberate guard against accidentally exposing the server; set it
  consciously, behind a network boundary.
- **Single service instance per state root.** After binding but before accepting
  work, the HTTP service creates a private `service-instance.json` lock under
  `$XDG_STATE_HOME/oraclemcp` (or `$HOME/.local/state/oraclemcp` when XDG is
  unset), containing pid/listen/start metadata. A second `serve --listen`
  process using that same state root fails closed with
  `ORACLEMCP_SERVICE_ALREADY_RUNNING` and reports that metadata instead of
  silently taking over another port or socket. Intentionally independent
  instances need distinct state roots and listener ports; the roots also
  separate service-owned credentials, audit records, and durable state.
- **Host / Origin allowlists.** `--http-allowed-host` and
  `--http-allowed-origin` (or `[http] allowed_hosts`/`allowed_origins`) gate the
  `Host` authority and browser `Origin`. Loopback authorities are allowed
  implicitly; everything else must be listed.
- **OAuth 2.1 bearer.** When OAuth is enabled,
  `/.well-known/oauth-protected-resource` stays public, `/mcp` requires a valid
  bearer token, and granted `oracle:*` scopes can only **lower** the effective
  operating ceiling: `oracle:read` caps the request at `READ_ONLY`,
  `oracle:write`/`oracle:execute` at `READ_WRITE`, `oracle:ddl` at `DDL`,
  `oracle:admin` at `ADMIN`. No scope can raise a profile above its `max_level`,
  and protected profiles stay `READ_ONLY`.
- **Per-client HTTP bearer.** `oraclemcp clients issue --label <client>
  --scope oracle:read` creates one opaque bearer for one MCP client and stores
  only a salted hash under `$XDG_STATE_HOME/oraclemcp/clients.json`. Enable this
  mode with `serve --client-credentials` or `service install
  --client-credentials`. Rotate or revoke one `client_id` without changing the
  others; issue/rotate print the new bearer once. Claude HTTP clients must carry
  it on the registered MCP URL, for example `claude mcp add oracle --transport
  http http://127.0.0.1:7070/mcp --header "Authorization: Bearer <bearer>"`.
- **Infra probes are intentionally small.** `/readyz`, `/healthz`, and
  `/metrics` are unauthenticated infrastructure surfaces and bypass OAuth/Host
  guards so supervisors can probe them. They must stay allow-list-first:
  readiness exposes process/readiness booleans only, metrics expose counters and
  redacted capacity labels, and OTLP export redacts span/log attributes before
  egress. These surfaces must not include `v$session`, database identity, SQL
  text, bind values, wallet paths, credential refs, or passwords.
- **TLS / mTLS.** Native rustls TLS is enabled with `[http.tls]` or
  `--tls-cert`/`--tls-key`. Adding `[http.tls.client_ca_path]` or
  `--mtls-client-ca` requires client certificates (mTLS) verified against that
  CA. Register each allowed client leaf DER SHA-256 fingerprint in
  `[http.mtls].client_fingerprints` or with `--mtls-client-fingerprint`; only
  then does the request get an `mtls:sha256:<hex>` principal. Server-only TLS
  encrypts the transport but is **not** application authentication — `/mcp`
  still needs per-client credentials, OAuth, or an explicit `--allow-no-auth`
  dev opt-in, and a non-loopback bind still needs `ORACLEMCP_HTTP_ALLOW_REMOTE=1`
  even with TLS. Native TLS on a non-loopback listener also emits
  `Strict-Transport-Security: max-age=31536000; includeSubDomains`; loopback
  HTTPS deliberately omits HSTS so local HTTP development is never pinned by a
  browser.
- **Dedicated control ingress.** Configure `[http.control]` (or
  `serve --control-listen <ADDR>`) only with native mTLS, a registered client
  fingerprint, and that `mtls:<fingerprint>` in
  `[http.operator].allowed_subjects`. This second listener serves only exact
  `/healthz`, `/readyz`, and `/operator/v1/*` routes. TLS handshakes and
  authenticated control requests have separate worker caps, so hostile sockets
  on the ordinary listener cannot consume the remote incident-response reserve.
  A CA-valid but unregistered certificate is closed before HTTP parsing.

Recommended production posture: bind behind a reverse proxy or service mesh,
use one scoped credential per MCP client or require OAuth with the narrowest
scope each client needs (`oracle:read` for read-only agents), enable mTLS with
registered leaf fingerprints for service-to-service callers, and keep
`max_level` pinned at the lowest level the workload requires.

---

## 5. Runbook

### 5.1 Preflight (before serving)

```sh
# Offline checks: thin driver, TNS/wallet resolution, classifier, NLS.
oraclemcp --json doctor

# Add live connectivity, auth, role/open-mode, standby, and the write-posture
# check (§3.5) for the profile you will serve.
oraclemcp --json doctor --online --profile db_ro
```

Both emit a single JSON object on stdout (`--json` is the alias for
`--robot-json`) and are redaction-safe to paste into an agent session. Do not
start serving until doctor is clean for the target profile.

### 5.2 Start

```sh
export ORACLE_APP_PASSWORD='...'          # the profile's credential_ref source
# stdio (an MCP client launches this; --allow-no-auth because the peer is trusted)
oraclemcp serve --profile db_ro --allow-no-auth

# HTTP (fail-closed; needs per-client credentials, OAuth, or --allow-no-auth)
oraclemcp --json clients issue --label claude --scope oracle:read
oraclemcp serve --profile db_ro --listen 127.0.0.1:7070 --client-credentials

# HTTP with OAuth (remote binds also need ORACLEMCP_HTTP_ALLOW_REMOTE=1)
export ORACLEMCP_OAUTH_HS256_SECRET='...'
export ORACLEMCP_HTTP_ALLOW_REMOTE=1      # only for a non-loopback bind
oraclemcp serve --profile db_ro --listen 0.0.0.0:7070 \
  --oauth-resource https://oraclemcp.internal/mcp \
  --oauth-issuer https://issuer.example.com \
  --oauth-required-scope oracle:read \
  --oauth-hs256-secret-ref env:ORACLEMCP_OAUTH_HS256_SECRET \
  --http-allowed-host oraclemcp.internal
```

Logs go to **stderr** (stdout stays pure JSON-RPC over stdio). Startup keeps the
tool surface and discovery available even when the live connection cannot open;
live tool calls then return structured error envelopes instead of crashing the
server.
Only one HTTP service instance is allowed per state root. If a second
`serve --listen` process finds the state-root `service-instance.json`, it exits
with `ORACLEMCP_SERVICE_ALREADY_RUNNING`; `oraclemcp --json service status`
includes the same instance discovery block for operator inspection. For two
intentionally independent local instances, give each an isolated state root and
a different port (with authentication configured separately for each root):

```bash
XDG_STATE_HOME=/srv/oraclemcp-state-a \
  oraclemcp serve --profile db_ro --listen 127.0.0.1:7070 --client-credentials
XDG_STATE_HOME=/srv/oraclemcp-state-b \
  oraclemcp serve --profile db_ro --listen 127.0.0.1:7071 --client-credentials
```

### 5.3 Drain and stop (SIGTERM)

`oraclemcp` shuts down gracefully on `SIGTERM`. The coordinator
(`oraclemcp-core` shutdown path):

1. Flips `/readyz` to 503 immediately so load balancers stop sending new work
   (in-flight requests continue).
2. Stops accepting new work.
3. Rolls back in-flight transactions.
4. Revokes outstanding session leases.
5. Drains the connection pool and flushes telemetry/audit exporters.
6. Exits.

Send `SIGTERM` (Kubernetes does this on pod termination) and allow the drain to
finish. Give it headroom: set `terminationGracePeriodSeconds` (≈45s in the §2
sketch) longer than your slowest in-flight tool call so the rollback/lease-revoke
sequence completes before `SIGKILL`. `/healthz` stays 200 while draining; the
process stays live until step 6.

If rollback, cancellation, network loss, or shutdown prevents the server from
proving the final database outcome, that physical session is quarantined and
never returned to reuse. Error/audit outcomes distinguish `rolled_back`,
`discarded_uncommitted`, `commit_in_doubt`, and `unknown_discarded`; a
`commit_in_doubt` record means the operator must verify the Oracle transaction
state before retrying non-idempotent work. For writable deployments, committing
tools also append durable write intents under
`$XDG_STATE_HOME/oraclemcp/write-intents/intents.jsonl` (or
`$HOME/.local/state/oraclemcp/...`). `commit_in_doubt` and unknown outcomes keep
the intent unresolved, so restart refuses writable service with
`ORACLEMCP_WRITE_INTENT_IN_DOUBT` until the database outcome is verified. Safe
terminal outcomes are recovered as a durable idempotency index and reject exact
confirmation-grant plus SQL replay after restart.
Stateful lane close records use tool `lane_lifecycle`, hash the internal
`LANE_CLOSE` marker without persisting it, and carry hash-covered `cancel.kind`
/ `cancel.reason` fields such as
`User/session_delete` for HTTP `DELETE /mcp` or `Shutdown/server_shutdown` for
listener drain.

### 5.3.1 Config reload and profile drain

Reload is validated as a config-to-config diff before any live state changes.
The hot-reloadable surface is deliberately narrow: profile additions and
compatible profile metadata changes can apply in place; HTTP transport, audit,
or `default_profile` changes require a process restart. A profile is retained
only when its connection, credentials, session setup, pool, exposure, and
operating-level fields are unchanged. Removed profiles and incompatible profile
changes are marked **draining**.

Draining is fail-closed and profile-scoped. Drained profiles are omitted from
the served `oracle_list_profiles` result, `oracle_switch_profile` refuses to
connect to them before resolving secrets or opening Oracle, and lanes already
pinned to a drained profile refuse further non-diagnostic work until the MCP
session is deleted or expires by the stateful idle TTL.

### 5.3.2 Allocator, workers, and lock order

The default `oraclemcp` build remains pure Rust and does not require a C
toolchain. Product builds that deliberately want mimalloc can compile the binary
with `--features mimalloc`, which installs `mimalloc::MiMalloc` as the Rust
global allocator. The feature is opt-in because it links native allocator code.

Service background work is behind explicit runtime gates:

- DB readiness probing starts only in served HTTP mode, after config resolution,
  and is owned by `DbReadinessPinger`; shutdown flips its stop flag and joins the
  probe thread.
- Stateful lane threads start only after HTTP session/principal resolution and
  capacity admission.
- Stateless generated-read workers start only for served HTTP stateless reads
  on allow-listed metadata tools and are keyed by server-derived principal plus
  active profile.
- Accepted HTTP(S) connection workers are admitted before spawning, so slow
  clients cannot create unbounded worker threads before request parsing.

The shared-state lock hierarchy is canonical and debug-asserted:

`Config watch/read -> Registry -> Lane(status) -> Lease -> Grants -> Audit-chain -> Metadata-cache`.

The high-risk rule is that the lane registry may hold only lane handles and
metadata. It must never hold the registry lock while sending to, closing, or
awaiting a lane. Debug builds assert that Registry-to-Lane AB-BA edge and the
concurrency contract keeps it named in the conformance matrix.

### 5.3.3 Connection pool and failover posture

The local stateless-read pool (`oraclemcp-db`, `[profiles.pool]`) is a bounded,
pure-Rust async pool — no Tokio/r2d2 boundary — for stdio/direct dispatch and
lane-local metadata reads where pool-backed reads are used. Served stateless
HTTP does not share that pool across lane runtimes; generated catalog/metadata
reads route through bounded per-subject/profile read-worker lanes, each with its
own reactor and Oracle connection. The local pool's operating posture:

- **Sizing.** `max_size` from the profile is a *ceiling*; the effective ceiling
  applied at construction is `min(max_size, cpu*2+1)` (plan §10), so a large
  configured ceiling never over-provisions sessions on a small host. `min_idle`
  connections are opened eagerly so a bad profile fails fast. `min_idle` is
  clamped to the resolved `max_size`.
- **Acquire timeout.** A checkout waits up to `acquire_timeout_secs` (default
  5s, accepted range 1–3600s) for a free or newly-openable connection. If none is available within the
  window — the pool is at `max_size` and all connections are in use — the
  checkout returns a `Pool` (BUSY) error rather than blocking forever. The
  per-DB session ceiling (admission layer) caps concurrent leases at the same
  `max_size`, so a flood sheds load deterministically instead of opening
  unbounded sessions.
- **Dead / torn connections (dirty-discard).** A connection whose call errored
  or was cancelled mid-flight is discarded **dirty**: it is dropped, never
  returned to the idle set, and the freed slot is decremented so a fresh session
  can replace it. A torn round trip can therefore never be reused. An idle
  connection that fails its pre-checkout liveness ping is likewise forgotten and
  a replacement is opened. This composes with the lease layer, which drops any
  session whose rollback/savepoint cleanup cannot be proven and records the
  safest known quarantine outcome.
- **Failover.** Transient connection errors (ORA-03113/03114/12170/12541/…) are
  the only retryable class and reads only — DML is never auto-retried
  (double-execute risk). RAC/ADB failover is handled by the driver/connect
  string; on a dead connection the pool discards dirty and the next checkout
  opens a fresh session against the (failed-over) listener. A read-only standby
  forces the session ceiling to `READ_ONLY` (§3.5, §5.8).
- **Official-driver handshake stalls.** The experimental password-only
  official alternate returns the request with a typed timeout at its absolute
  deadline and discards that actor. The upstream synchronous handshake itself
  cannot be cancelled: at most two such threads remain blocked, and new
  official attempts wait no more than 250 ms before one fresh driver-cx
  fallback. Closing the peer socket or the operating system's TCP timeout
  releases the held slot; a timed-out actor session is never reused. See
  [ADR 0014](adr/0014-blocking-driver-backend-execution-model.md#residual-upstream-limit-mitigated).
- **`EXPIRE_TIME`.** The pinned `oraclemcp-driver-cx` 0.10.0 stack parses
  `EXPIRE_TIME`, applies it as TCP keepalive on the connection, and honors
  `TRANSPORT_CONNECT_TIMEOUT` for the connect handshake.

Checkout accounting is observable via `PoolMetrics` (`acquired`, `released`,
`discarded`, `in_use`, `open`); `is_balanced()` asserts every acquire was
returned clean or discarded dirty (zero leaked sessions) and `is_bounded()`
asserts `open ≤ max_size`. These are the invariants the B3 load/soak harness
checks (see `docs/performance-footprint.md`).

Served stateful HTTP lanes have a separate N4 admission gate before the lane
thread or lane-owned Oracle connection can be opened. The HTTP listener also
admits accepted connection workers before spawning the per-connection thread,
and long-lived Streamable HTTP GET/SSE subscribers have their own transport cap
because they are not Oracle lanes. The current served defaults are upper
bounds: 8 stateful lanes per starting profile across principals and 64 lanes
per host, configured by `http.stateful_per_profile_cap` and
`http.stateful_host_cap`. Transport admission separately bounds SSE subscribers
per principal and holds 1 operator slot and 1 doctor/readiness slot out of its
64-slot budget; accepted connection workers share the same host budget
with the same reserve. N4b finalized those shipped upper bounds from the CX-I6
Phase-0 measurement recorded in
`tests/artifacts/perf/20260630-cx-i6-phase0-capacity/RESULTS.md`, which observed
2.00 OS threads and 4.00 file descriptors per warmed stateful lane and enough
finite fd/task headroom for the 64-slot host candidate on the measured dev host.
When regular capacity is exhausted, HTTP paths that can speak HTTP return the
typed `AT_CAPACITY` error with `retry_after_ms`, HTTP 429, `Retry-After`, and a
redacted capacity snapshot; HTTPS sockets rejected before the TLS handshake are
closed at the transport boundary. The snapshot reports capacities and redacted
subject length only; it does not echo bearer tokens, raw principals, profiles,
connect strings, or credentials. Runtime effective-cap surfaces still clamp the
configured caps by the service context's visible DB/session, fd, task, and
memory budgets when those values are available.

Authenticated MCP POST/GET/DELETE and authorized `/operator/v1` calls also pass
through a per-principal request-rate limiter backed by asupersync
`RateLimiter`. This is separate from the N4 concurrency caps above. Limiter
buckets are derived from a fixed traffic surface plus a server-derived principal
hash, the resident bucket set is bounded, and operator traffic has a separate
bucket from MCP traffic so a hot MCP caller does not consume the operator
request-rate slot. Health/readiness observability routes are not charged to MCP
request-rate buckets. Rejections use the same HTTP shape as capacity pressure:
typed `AT_CAPACITY`, `retry_after_ms`, HTTP 429, `Retry-After`, and a redacted
rate-limit snapshot. The limiter does not implement optimizer or query-cost
budgets; those remain deferred policy work.

`oraclemcp --json service install --dry-run` includes the generated service-unit
hardening. On Linux systemd user units are `Type=notify`/`NotifyAccess=main`,
restart on failure, and set `LimitNOFILE=65536`, `TasksMax=512`,
`MemoryMax=2G`, and `OOMScoreAdjust=100`. launchd agents get `KeepAlive` plus
file/process `SoftResourceLimits`; Windows services get automatic start plus an
SCM restart-on-failure policy. `oraclemcp --json doctor` reports those
configured caps alongside the effective limits visible to the current process
and cgroup. Run doctor from the installed service context when you need the
service-inherited effective values rather than the invoking shell's limits.

### 5.3.4 Persistent service file store

Service-owned state uses the shared `oraclemcp-core` file-store primitives under
the XDG state directory (`$XDG_STATE_HOME/oraclemcp`, or
`$HOME/.local/state/oraclemcp`). The contract is files-first and does not use
SQLite: every mutation requires the service lock token, writes a private temp
file, fsyncs it, renames it into place, and fsyncs the parent directory.

Future service features must not interpolate profile, principal, author, or
proposal names into paths. Use the file-store `StoreId::content_hashed` helper
for untrusted names and keep collection names as fixed code-owned segments.
JSONL-style prunable stores recover by truncating a torn tail and rebuilding an
offset index from complete lines. Retention is only for prunable data such as
metrics snapshots; audit data is explicitly non-prunable.

On Windows the state directory and its files are private to the account that
runs the service. When you upgrade from 0.11 or earlier:

- Stop the old service first, then start the new version as the same account.
- An existing directory and everything in it is tightened at the first start. It
  may belong to that account, to Administrators (after a start in an elevated
  prompt) or to SYSTEM.
- If another account owns it, or the service may not change its access list, the
  start is refused. The error shows the `takeown` and `icacls` commands that
  repair it; check the contents, run them in an elevated prompt and start again.
  If `takeown` asks whether to replace the permissions of a folder, answer yes. A
  file with an access list of its own may then be named in the next error.
- Use one account per state directory. If the service runs as SYSTEM, run
  `service backup` as SYSTEM too: a directory that is private to another account
  is refused, and the error names that account. If the account was deleted, the
  error shows the repair commands instead.
- A path through a junction, symbolic link or mounted folder is refused, and the
  error names that folder. Set `XDG_STATE_HOME` to the real path.

The audit log, its WORM copy and the shipping spool follow the same rules. Give
the audit log and the WORM copy a dedicated folder: a folder that others can open
and that also holds other files, or the root of a drive, is refused, because
making it private would lock out everyone else who uses it. Rotated logs may stay
there if their name starts with the log's, such as `audit.jsonl.1`.

Back up the service-owned files with:

```sh
oraclemcp --json service backup --dry-run
oraclemcp --json service backup --yes
```

The backup creates a new manifest directory outside the service state root by
default, snapshots `$XDG_STATE_HOME/oraclemcp` (or the `$HOME/.local/state`
fallback), includes the resolved `profiles.toml`, skips transient
`.service.lock`, and records SHA-256 metadata for copied config/audit files.
Use `--output <new-dir>` when you need to choose the destination; the command
refuses an output directory inside the state root or an existing directory so it
never recursively backs itself up or overwrites a previous backup.

Restore is a deliberate recovery path:

```sh
oraclemcp --json service restore /path/to/backup --dry-run
oraclemcp --json service restore /path/to/backup --yes
```

`restore --dry-run` reads the manifest and verifies the backed-up audit
hash-chain with the same key resolution as `oraclemcp audit verify`. `restore
--yes` then stops the service through the configured service manager, restores
the manifest files, and starts the service again. A broken or unverifiable audit
chain fails before any file is restored. Restore does not trust stored SQL
verdicts or proposal review metadata; after restart, config loading, profile
ceilings, classifier checks, grants, and audit append paths run normally.

### 5.4 Verify the audit trail

Privileged actions are written to a hash-chained, HMAC-SHA256-signed audit log
(out-of-band of the Oracle session). Verify the chain offline at any time:

```sh
oraclemcp audit verify /path/to/audit.jsonl
oraclemcp audit verify /path/to/audit.jsonl --with-db-evidence
```

`verify` re-walks the file, recomputes every hash link, and re-checks the keyed
MAC with the configured active plus `[[audit.verification_keys]]` keyring; it
exits non-zero on a broken link or a
recompute-without-key forgery. It also cross-checks the **head anchor sidecar**
(`<audit path>.anchor`), which the server maintains automatically: a keyed-MAC
attestation of the last durably-fsynced record (`seq` + `entry_hash`). Because
a valid *prefix* of a chain is itself a valid chain, the anchor is what makes
**tail truncation** (deleting the last N records) detectable — `verify` reports
`TRUNCATED` and exits non-zero when the chain ends before the anchored head,
and fails closed on a rewritten, forged, or corrupt anchor.

Anchor crash-consistency semantics: the record fsync always happens **before**
the anchor update, so after a crash the anchor may be *behind* the chain head
(reported as `anchor: behind`, explainable — never tamper evidence on its own),
but can never be *ahead* of it. A log without a sidecar (written by a pre-anchor
release, or with the anchor removed) still verifies, with an explicit
`anchor: absent` advisory — treat an unexpectedly missing anchor as suspicious.
Local anchoring cannot detect a full-state rollback (an old anchor replayed
together with its matching chain prefix) or an attacker holding the signing
key; the WORM/SIEM mirror (§5.6) covers those. When you copy an audit log for
offline verification, copy the `.anchor` sidecar along with it (`service
backup` does this for you).

Configure the log under `[audit]` in your config
(`path`, `key_ref` as a secret-ref like `env:ORACLEMCP_AUDIT_KEY`, and `key_id`
to label the single active signing key; the default key id is `default`). Old
keys are retained as `[[audit.verification_keys]]` entries and are
verification-only. When
resolved, the audit signing key must contain at least 32 bytes of randomly
generated key material; empty, newline-only, and shorter keys fail closed. When
`[audit].path` is unset, the binary writes to
`$XDG_STATE_HOME/oraclemcp/audit/audit.jsonl`, or
`$HOME/.local/state/oraclemcp/audit/audit.jsonl` when `XDG_STATE_HOME` is unset.
Back up and rotate this log like any other security record, and verify it after
incident review.

Audit records are additive and format-versioned. Current records carry
`schema_version = 7`, a structured server-derived `subject`, optional database
evidence, exact and normalized SQL hashes, injective canonical framing for
optional values, and a fixed redaction marker instead of a SQL-text preview.
`audit verify` still accepts signed v1-v5 records byte-for-byte, so existing logs
do not need to be rewritten.

Schema v1-v5 records may already contain the first 120 SQL characters in their
signed `sql_preview` field. Those bytes cannot be redacted in place without
invalidating the hash chain and keyed MAC, and a WORM copy cannot be rewritten
at all. Treat an upgrade as an incident-review boundary: restrict access to
historical files, review their retention and destination permissions, rotate to
a fresh log when policy requires physical separation, and do not newly backfill
historical JSON/WORM/CEF/syslog records to a broader destination before that
review. New v6 records retain exact statement identity as `sql_sha256` while
persisting no SQL text.

Use `--with-db-evidence` when reviewing a v3-or-newer audit chain after incident
response or a dashboard proof-bundle export. The verifier still runs offline:
it first verifies the signed hash-chain, then summarizes the hash-covered
database evidence already present in the records. A `correlated` report means
at least one verified record carries Oracle session correlation fields such as
`sid`, `serial_number`, `client_identifier`, `module`, or `action`. A
`degraded` report means those fields were missing or the recorder stored a
stable `db_evidence_unavailable:*` marker, for example when the self-lane or
monitor profile could not read the session metadata. The report includes
counts and a bounded sample of non-secret sequence-to-session tags; it never
prints raw SQL, bind values, credential references, or audit signing key
material.

For a 0.4.x layout that still has the default audit log at
`~/.config/oraclemcp/audit.jsonl`, `oraclemcp doctor` reports the legacy layout.
`oraclemcp doctor --fix` copies that JSONL byte-for-byte into the XDG state
audit path when the current target is absent, writes a backup artifact first,
and leaves the legacy source untouched. If both legacy and current audit chains
exist with different bytes, doctor refuses to merge them; verify the chains
manually and set `[audit].path` explicitly if you need a non-default location.

The `/operator/v1` API is gated above ordinary MCP subjects. An OAuth/mTLS
principal is an operator only when its server-derived subject key, such as
`mtls:sha256:<hex>`, appears in `[http.operator].allowed_subjects`; otherwise
only the unauthenticated loopback local-owner path is accepted by default.
Authorized operator API actions append to the same signed audit chain before
routing, and fail closed if no audit sink is configured.

Operator v1 is versioned and schema-first. `GET /operator/v1/schema` serves the
generated schema bundle (`schemas/operator.schema.json`), while the captured UI
fixtures in `tests/fixtures/ui/operator-v1/` are validated by
`scripts/ui_fixtures_validate_against_rust_schema.sh`. REST routes expose
health, metrics, audit-tail summaries, active lane summaries, and unavailable
`v$session` status until a monitor profile is configured. `GET
/operator/v1/audit-tail` accepts `limit`, `subject_id_hash` (or `subject`),
`tool`, `level`/`danger_level`, `decision`, and `outcome` filters. Its timeline
and `export=proof-bundle` response are allow-list-first: raw subject ids, SQL
text/previews, bind values, and secrets are not exported. Records include
`sql_sha256`, DB-evidence columns, chain hashes/signature metadata, and a
structural hash-chain status for the full file. Keyed MAC verification still
requires the audit signing key and remains the offline
`oraclemcp audit verify` path. `GET
/operator/v1/events` streams redacted SSE event envelopes with `event_seq`,
`event_id`, `lane_id`, `subject_id_hash`, `redaction_level`, and
`schema_version`. It accepts `cursor` or `Last-Event-ID` to resume from a
bounded in-memory ring keyed by server-derived subject hash and `lane_id`; stale
query cursors return typed `410 operator_stream_cursor_expired`, while stale
`Last-Event-ID` resumes include an `operator.stream_gap` marker. A cursor from
another lane is rejected before replay. Gated-action routes forward to the
existing MCP `tools/call` dispatcher so all SQL guards and confirmation-token
checks remain in one place. The browser Workbench uses this surface directly:
`oracle_preview_sql` for classify/preview, `oracle_query` for read execution,
and `oracle_execute` for guarded DML. When the binary is built with
`plsql-intelligence`, the Workbench IDE panel also forwards the static
`oracle_plsql_parse`, `oracle_plsql_analyze`, `oracle_plsql_lineage`,
`oracle_plsql_sast`, `oracle_plsql_doc`, and `oracle_plsql_what_breaks` tools
through `/operator/v1/actions/execute`; live PL/SQL snapshot/blast-radius tools
remain MCP-only. Browser-originated DDL/Admin apply is release-gated and
rejected before MCP dispatch; DDL preview remains available, and non-browser
operator API callers keep the normal profile-ceiling path.
`/operator/v1/change-proposals` backs the dashboard Reviews board. Drafted
proposals are profile-scoped service-state files keyed by `(profile, author)`;
they store SQL as `sql_template` plus captured `binds`, expose redacted board
views, and do not bind or acquire a lane until apply. Apply loads the stored
proposal, re-runs the classifier on each current template, then forwards each
statement through the same gated action route. Stored verdicts are treated as
review metadata only and are never trusted for authorization. Multi-statement
apply is reported honestly as sequential stop-on-failure, with per-statement
DML / per-object DDL semantics rather than a false all-or-nothing DDL claim.
For source-replaceable `CREATE OR REPLACE` DDL (`PACKAGE`, `PACKAGE BODY`,
`PROCEDURE`, `FUNCTION`, `TRIGGER`, `TYPE`, `TYPE BODY`, and `VIEW`), proposal
apply attempts to fetch the current source before dispatch and stores it as a
content-addressed service-owned snapshot. `/operator/v1/source-history` returns
source-free snapshot metadata; `/operator/v1/source-history/revert` drafts a
new DDL Change Proposal from a selected snapshot, so revert still requires the
normal preview, confirmation, classifier, profile-ceiling, and audit path.
New objects or prior source that is not visible are reported as skipped snapshot
coverage, not as a universal DDL undo guarantee.
The Reviews page also exposes schema diff + migration export for two supplied
schema snapshots. The diff view is redacted to object metadata, hashes, and
counts; the generated migration script is an explicit reviewable file artifact.
Snapshot identities are explicit: each object carries an optional
`owner: {text, quoted}`, an allowlisted `object_type`, and
`name: {text, quoted}`. Unquoted names use Oracle's uppercase folding while
quoted names remain exact; duplicate concrete identities are rejected rather
than collapsed. Generated drops quote owner/name safely, and operations such as
standalone constraints or body-only drops remain review-only when the snapshot
lacks the parent-object context needed for correct DDL.
Drafting executable steps creates a normal DDL Change Proposal, so apply still
uses apply-time reclassification, confirmation, profile ceilings, idempotency,
and audit. The export is honest about Oracle DDL atomicity: successful DDL steps
may commit before a later step fails.
Gated action and proposal apply calls carry an in-memory idempotency ledger:
send `Idempotency-Key`, `idempotency_key`, or `request_id` for explicit retry
identity, or let the server derive a key from the
route/tool/subject/lane generation/arguments. Same-key retries replay the
original redacted response; concurrent duplicates return
`operator_idempotency_in_progress`; same-key request drift returns
`operator_idempotency_key_conflict`. Durable crash safety for committing SQL is
still the write-intent/audit path, not this HTTP-edge cache.

### 5.5 Rotate credentials and keys

- **DB credential:** update the secret behind `credential_ref` and restart (or
  re-point the `env:` / `file:` / `keyring:` reference and restart). For proxy auth, rotate the *proxy*
  credential.
- **OAuth HS256 secret:** rotate the value behind `--oauth-hs256-secret-ref` and
  restart; tokens signed with the old secret stop verifying. The resolved key
  must contain at least 32 bytes of randomly generated key material.
- **Per-client HTTP access credential:** service-owned client credentials live
  in `$XDG_STATE_HOME/oraclemcp/clients.json` (or
  `$HOME/.local/state/oraclemcp/clients.json`) as salted hashes only. Issued
  bearer values are shown once. For an already running listener, use the
  authorized operator endpoints instead of restarting the service:

  | Operation | Endpoint | Body |
  | --- | --- | --- |
  | List redacted client metadata | `GET /operator/v1/client-credentials` | none |
  | Rotate one bearer | `POST /operator/v1/client-credentials/rotate` | `{"client_id":"..."}` |
  | Revoke one bearer | `POST /operator/v1/client-credentials/revoke` | `{"client_id":"..."}` |

  The dashboard supplies its normal pairing, CSRF, and route-action tickets;
  non-browser calls require ordinary `/operator/v1` authority. Rotation first
  makes the new credential generation authoritative, returns the replacement
  bearer once, and then closes only that client's HTTP sessions, buffered SSE
  results, and stateful lanes. Revocation follows the same close path without
  returning a bearer. The resulting generation floor rejects both subsequent
  old-bearer requests and an old bearer that was authenticated but is still
  mid-lane creation, so it cannot acquire a new live session after the
  operation completes. Reconnect with the replacement bearer after rotation;
  other clients remain unaffected. These opaque client bearers have no embedded
  expiry; rotate or revoke is their terminal lifecycle event. OAuth access-token
  `exp` is checked when each HTTP request is authenticated: an already-expired
  token is refused at admission, while a request already admitted runs under
  its captured grant rather than being cancelled partway through.
- **Audit signing key:** move the current `key_id`/`key_ref` pair into
  `[[audit.verification_keys]]`, configure a new randomly generated active key
  of at least 32 bytes, then restart. Startup authenticates the old chain and
  anchor before accepting the transition. Keep each historical entry until all
  records, backups, and mirrors signed by it have expired. Never rotate bytes
  behind an unchanged ID.

```toml
[audit]
key_id = "2026-q3"
key_ref = "env:ORACLEMCP_AUDIT_KEY_2026_Q3"

[[audit.verification_keys]]
key_id = "2026-q2"
key_ref = "env:ORACLEMCP_AUDIT_KEY_2026_Q2"
```

### 5.6 Ship the audit log to a WORM store / SIEM

The signed local audit log (§5.4) is the authoritative security record. For
defense in depth — so a tamper attempt at the *local* file is also detectable at
an independent destination — you can mirror every signed record to an external
**write-once-read-many (WORM)** store and/or a SIEM. Shipping is **off by
default**: nothing is forwarded unless you configure `[audit.shipping]` with at
least one destination.

```toml
[audit]
key_ref = "env:ORACLEMCP_AUDIT_KEY"
key_id  = "2026-q2"

[audit.shipping]
# A WORM mirror: a byte-identical JSONL copy, written O_APPEND. Point it at a
# WORM-mounted volume or an object-lock bucket's sync directory.
worm_path = "/mnt/worm/oraclemcp-audit.jsonl"

# And/or an HTTPS SIEM endpoint that receives one signed record per POST.
siem_endpoint        = "https://siem.example.com/services/collector/raw"
siem_format          = "json"            # json (default) | cef | syslog
siem_auth_header_ref = "env:SIEM_TOKEN"  # secret-ref for the auth header value
siem_auth_header_name = "Authorization"  # defaults to Authorization
```

The WORM destination must be a different filesystem object from the primary
audit log. Startup compares normalized paths and the identities of the opened
files, rejecting direct paths, relative aliases, symlinks, and hard links before
any signed record is appended. This check is fail-closed because mirroring into
the primary file would duplicate each sequence and corrupt the audit chain.

How it behaves — the load-bearing properties:

- **Fail-safe ordering.** Each record is written and **fsynced to the local log
  first**; only then is it mirrored to the WORM file / SIEM. A forwarding
  failure (an unreachable SIEM, a full WORM volume) is logged and counted, never
  fatal — the audited call still succeeds and the local signed chain stays
  complete. The local log is the record of record; shipping is a mirror.
- **Tamper-evidence end to end.** The forwarded stream is the *same* signed
  records, in `seq` order. The `json` format and the WORM mirror are
  byte-identical JSONL, so you verify the destination copy with the same tool:
  `oraclemcp audit verify /mnt/worm/oraclemcp-audit.jsonl`. The keyed MAC means a
  forger who lacks the signing key cannot mint a record `verify` will accept,
  even with write access to the destination.
- **SIEM-native formats.** `cef` emits ArcSight CEF v0 and `syslog` emits
  RFC-5424, each carrying the chain-integrity fields (`seq`, `prevHash`,
  `entryHash`, `keyId`, `signature`) in the extension / structured-data element
  so a SIEM rule can alert on a gap or a re-signed record. New v6 records carry
  SQL hashes plus a fixed redaction marker, never SQL text or bind values. Do
  not newly re-ship historical v1-v5 records until their legacy preview fields
  have been reviewed as described in §5.4. The RFC-5424 MSG is always a
  literal-free tool/hash summary, including when formatting a historical
  record; control characters are encoded so a raw line-oriented collector sees
  exactly one event per POST. Historical CEF/JSON/WORM copies still retain their
  signed legacy preview and remain subject to the §5.4 review boundary.
- **No new network stack.** The SIEM forwarder POSTs over the same Tokio-free
  asupersync HTTP/1 client the OTLP exporter uses; there is no reqwest/hyper/tokio
  in the production graph.
- **Confidential transport, without downgrade.** Remote SIEM endpoints must use
  `https://`. The only plaintext exception is an unauthenticated endpoint whose
  host is a literal loopback IP (`127.0.0.0/8` or `[::1]`), intended for a
  same-host development collector. `localhost`, private-network addresses, and
  every plaintext endpoint with `siem_auth_header_ref` are rejected. There is
  no insecure override, including for protected profiles. The forwarder never
  follows redirects: configure the final ingest URL directly so neither an
  authentication header nor a signed audit body can be replayed to a downgraded
  or different destination.

Operator setup for the destination:

- **WORM bucket / volume.** Enable object-lock / WORM retention on the bucket or
  mount (e.g. S3 Object Lock in compliance mode, or an append-only filesystem).
  oraclemcp writes `O_APPEND` and never seeks or truncates; the write-once
  guarantee is enforced by the destination. Size retention to your compliance
  window and back the volume up like any security record.
- **SIEM endpoint.** Use an HTTPS raw/HEC-style ingest endpoint that accepts a POST body
  per event. Provision the ingest token as the secret behind
  `siem_auth_header_ref` (for example `env:`, `file:`, or `keyring:`; `literal:`
  is rejected on `protected` profiles). Set a retention policy on the SIEM index to match the
  WORM window.
- **Verify the mirror after incident review**, exactly as for the local log
  (§5.4): a `BROKEN` result names the first divergent `seq`.

### 5.7 Live verification against a test database

The offline suite needs no database. To exercise the live thin paths
(connectivity, auth, the profile/config matrix, and the load/soak), point the
unified `ORACLEMCP_TEST_*` env at a real Oracle 23ai. A throwaway Oracle FREE
instance is enough — it provides `FREEPDB1` on `:1521`:

```sh
docker run -d --name oracle-free -p 1521:1521 \
  -e ORACLE_PASSWORD=<pw> gvenzl/oracle-free:23-slim
```

The live tests read these env vars (unified across the suite):

```sh
# Required for any live test.
export ORACLEMCP_TEST_DSN=localhost:1521/FREEPDB1
export ORACLEMCP_TEST_USER=...
export ORACLEMCP_TEST_PASSWORD=...

# Optional, per scenario:
#   ORACLEMCP_TEST_WALLET_LOCATION, ORACLEMCP_TEST_WALLET_PASSWORD  (TCPS/wallet)
#   ORACLEMCP_TEST_SSL_SERVER_DN_MATCH, ORACLEMCP_TEST_SSL_SERVER_CERT_DN, ORACLEMCP_TEST_USE_SNI
#   ORACLEMCP_TEST_PROXY_USER, ORACLEMCP_TEST_PROXY_TARGET_SCHEMA  (proxy auth)
#   ORACLEMCP_TEST_DRCP=1, ORACLEMCP_TEST_DRCP_CLASS               (DRCP routing)
#   ORACLEMCP_TEST_EDITION, ORACLEMCP_TEST_APP_CONTEXT            (edition / app context)

# Live profile/config matrix.
cargo test -p oraclemcp-db --features live-xe --test live_oracle -- --nocapture

# Heavy load/soak — additionally opt-in via ORACLEMCP_LIVE_XE=1.
ORACLEMCP_LIVE_XE=1 cargo test -p oraclemcp-db --test load_soak -- --ignored --nocapture
```

The structured e2e harness wraps the same suites and is the standard entrypoint
for acceptance beads:

```sh
# Validate harness wiring without running cargo subcommands.
bash scripts/e2e/run_all.sh --log --dry-run

# Run all offline e2e scenarios; live Oracle scenarios skip unless explicitly gated.
bash scripts/e2e/run_all.sh --log
```

Every script under `scripts/e2e/` accepts `--log` and emits JSON-line events to
stderr with `event`, `phase`, `ts`, `duration_ms`, `lane`, `subject`, `sid`,
`profile`, `level`, `grant`, and `outcome`. Command output stays on stdout. On
failure the harness emits a `CRASHPACK=... SEED=...` replay pointer and stores
artifacts under `target/e2e/`. Live scripts require the `ORACLEMCP_TEST_*`
database env plus `ORACLEMCP_LIVE_XE=1`, and they refuse production-looking DSNs
or users before cargo starts.

The load/soak is gated behind `ORACLEMCP_LIVE_XE=1` (a second, explicit opt-in
on top of the connection env) and skips with a clear message when it is unset.
Latency thresholds and the run-recording table are in
[`performance-footprint.md`](performance-footprint.md).

### 5.7.1 Oracle version matrix (pre-23ai coverage — required release gate)

A single 23ai test lane is not enough: the 0.6.x field test shipped a driver
connect path that worked against 23ai and failed against every older server.
`scripts/e2e/oracle_version_matrix.sh` closes that gap by running the **full
operating-level ladder end-to-end over MCP stdio** against three throwaway lab
lanes — Oracle XE 18, XE 21, and FREE 23ai (`free23` is the regression bar).
It is a **required** item on the [release checklist](release-checklist.md)
(operator-run; CI has no live databases).

#### Rig L1: local container lifecycle

The local rig's L1 helper reuses the three existing lab containers
(`oracle-xe18-1518`, `oracle-xe21-1520`, and `rust-oracledb-free`) rather than
creating a parallel compose stack. One command starts any stopped lanes, waits
for the driver's `DATABASE IS READY TO USE` sentinel, invokes the driver's
idempotent fixture bootstrap, smoke-queries `SELECT 1 FROM dual` on each PDB,
and tears down only lanes that this invocation started:

```bash
bash scripts/rig/oracle_l1.sh run --log
```

It never creates or removes a container, and it leaves pre-existing running
lanes untouched. The command reads the existing local containers' configured
`ORACLE_PASSWORD` values without logging or persisting them, so it needs no
credential setup for the standard lab. If a password was rotated after its
container was created (or the container config does not retain it), override
only that lane with `ORACLEMCP_RIG_L1_<LANE>_ADMIN_PASSWORD`; the shared
`ORACLEMCP_RIG_L1_ADMIN_PASSWORD` remains an optional fallback when all lanes
intentionally share one password. Use `--dry-run` to validate wiring and emit
the same structured JSON-line plan without touching Docker. This L1 helper
does not cover remote databases, OCI Autonomous DB, or a lab whose SYS
credential is operator-only and absent from container config: it fails before
bootstrap or SQL rather than silently skipping those lanes. When R0 adds
`scripts/rig/rig.sh`, it is the single operator entry point and must invoke
this L1 helper; do not add a second container harness.

The `run` cycle also seeds and verifies the D2 capability fixtures (typed
values, LOBs, REF CURSOR/output packages, statement-cache and transaction
targets, plus SODA/VECTOR where supported). Older XE lanes carry an explicit
negative VECTOR probe so an unsupported capability cannot be mistaken for
coverage. To exercise the adapter-level DRCP identity-bleed regression directly
against FREE 23ai, run `bash scripts/rig/oracle_l1.sh drcp-identity --log`;
this command is expected to fail until the profile switch clears prior session
identity (B14a), which is the fixture's proof boundary.

Per lane, against the real binary with a lane-scoped `max_level = "DDL"` lab
profile and an isolated `XDG_STATE_HOME`:

1. `--json doctor --online --profile <lane>` — connectivity green;
2. READ_ONLY — `oracle_query` row-VALUE assertions (per-lane `v$version`
   banner match, arithmetic), and an INSERT refused with the structured
   `OPERATING_LEVEL_TOO_LOW` envelope;
3. READ_WRITE — `oracle_preview_sql` verdict → `oracle_set_session_level`
   preview → confirmation grant → elevation; `oracle_execute` without commit
   proves rollback-by-default (row absent), then preview → grant →
   `commit=true` proves persistence (row counts asserted via `oracle_query`);
4. DDL — governed `CREATE TABLE` / `DROP TABLE` through the
   preview → confirmation-grant → execute gate, existence verified via
   `oracle_describe` + `oracle_query` (throwaway `E2E_LADDER_<pid>` names,
   cleaned up through the same governed path);
5. drop back to READ_ONLY (`action=drop`) and prove writes refuse again;
6. audit evidence — the signed hash-chain in the run's isolated state dir
   holds records for every privileged step, re-verified with
   `oraclemcp audit verify`.

```sh
# Throwaway lab lanes (distinct host ports, mirroring the driver repo matrix):
docker run -d --name oracle-xe18 -p 1518:1521 -e ORACLE_PASSWORD=<pw> gvenzl/oracle-xe:18-slim
docker run -d --name oracle-xe21 -p 1520:1521 -e ORACLE_PASSWORD=<pw> gvenzl/oracle-xe:21-slim
docker run -d --name oracle-free -p 1522:1521 -e ORACLE_PASSWORD=<pw> gvenzl/oracle-free:23-slim

# The lane DB user needs CREATE TABLE in its own schema (gvenzl's APP_USER is fine).
ORACLEMCP_LIVE_XE=1 \
ORACLE_MATRIX_XE18_USER=<lab-user>  ORACLE_MATRIX_XE18_PASSWORD=<lab-pw> \
ORACLE_MATRIX_XE21_USER=<lab-user>  ORACLE_MATRIX_XE21_PASSWORD=<lab-pw> \
ORACLE_MATRIX_FREE23_USER=<lab-user> ORACLE_MATRIX_FREE23_PASSWORD=<lab-pw> \
bash scripts/e2e/oracle_version_matrix.sh --log
```

**Flashback (AS-OF / SCN-diff) lane coverage.** `DBMS_FLASHBACK` ships and is
`VALID` on XE 18c, XE 21c *and* FREE 23ai — it is **not** a 23ai-only feature and
not a licensed one. What a stock gvenzl lane lacks is the **grant**, so an
ungranted lane exercises only the typed *refusal* path. Grant it per lane to
cover the positive replay path. The grant must come from `SYS`: `SYSTEM` cannot
grant on a `SYS`-owned package and fails `ORA-01031`.

```sh
# Per lane, once. Replace <lab-user> with the lane's DB user.
docker exec -i oracle-xe18 sqlplus -S -L 'sys/<pw>@localhost:1521/XEPDB1 as sysdba' \
  <<<'GRANT EXECUTE ON SYS.DBMS_FLASHBACK TO <lab-user>;'
```

Both postures are supported and asserted, so neither is a silent gap:

| Lane state | What the suite proves |
| --- | --- |
| **Granted** | The real flashback replay: an audited SCN replays the same committed rows. |
| **Not granted** | A typed, version-aware refusal (`capability_unavailable`, naming the observed server version) — never a silent degrade to a current read. |

Verify a lane is granted before expecting the positive path:

```sh
docker exec -i oracle-xe21 sqlplus -S -L '<lab-user>/<lab-pw>@localhost:1521/XEPDB1' <<'EOF'
DECLARE n NUMBER;
BEGIN
  n := DBMS_FLASHBACK.GET_SYSTEM_CHANGE_NUMBER;
  DBMS_FLASHBACK.ENABLE_AT_SYSTEM_CHANGE_NUMBER(n);
  DBMS_FLASHBACK.DISABLE;
END;
/
EOF
```

`PLS-00201: identifier 'DBMS_FLASHBACK' must be declared` means the grant is
missing (that lane will take the refusal path), **not** that the version lacks
the package.

`ORACLE_MATRIX_<LANE>_DSN` overrides the default `localhost` ports and
`--lane xe18|xe21|free23` runs a subset while debugging (the release gate
requires all three green). The script refuses production-looking DSNs/users,
keeps credentials out of the generated profile file (`credential_ref`
indirection), and writes per-step JSON evidence plus the doctor/audit JSON
under `target/e2e/oracle_version_matrix/<run>/<lane>/`.

**Optional genuine-19c lane (operator-run extra, not a gate requirement).**
The gvenzl matrix has no 19c image, but Oracle publishes a full EE image on
the Oracle Container Registry, free for dev/test after accepting the terms
with an OTN (oracle.com) login: sign in at `container-registry.oracle.com`,
accept the Database repository terms, then
`docker login container-registry.oracle.com` and run e.g.
`container-registry.oracle.com/database/enterprise:19.19.0.0` (or the current
19c tag) with a PDB service, create a lab user with `CREATE SESSION` +
`CREATE TABLE` + quota, and point a lane at it, e.g.
`ORACLE_MATRIX_XE18_DSN=localhost:<port>/<pdb-service>` with an adjusted
`ORACLE_MATRIX_XE18_BANNER_REGEX='Oracle Database 19c'` (the lane slot names
are fixed; the endpoint is yours). Note the EE image is large (multi-GB) and
takes several minutes to initialize on first start.

---

## 6. Verifying release artifacts (SBOM, provenance, signatures)

Every tagged release is built by [`.github/workflows/release.yml`](../.github/workflows/release.yml)
and carries supply-chain evidence so a third party can prove *what* an artifact
is and *where it came from* before trusting it. The release produces, for each
platform archive (`.tar.gz` / `.zip`):

- a SHA-256 checksum (`*.sha256`),
- a standardized keyless [cosign](https://docs.sigstore.dev/) signature bundle
  (`*.sigstore.json`), bound to the release workflow's OIDC identity, and
- a [SLSA-style build provenance attestation](https://slsa.dev/) recorded in the
  repository's attestation store, plus a downloadable cosign blob-attestation
  bundle (`*.attestation.sigstore.json`) for archive-first installers.

The binary archive matrix is:

- `oraclemcp-x86_64-unknown-linux-gnu.tar.gz`
- `oraclemcp-x86_64-unknown-linux-musl.tar.gz`
- `oraclemcp-aarch64-unknown-linux-gnu.tar.gz`
- `oraclemcp-aarch64-unknown-linux-musl.tar.gz`
- `oraclemcp-x86_64-apple-darwin.tar.gz`
- `oraclemcp-aarch64-apple-darwin.tar.gz`
- `oraclemcp-x86_64-pc-windows-msvc.zip`

A CycloneDX 1.5 release SBOM
(`oraclemcp-<version>.cdx.json`, plus its own `.sigstore.json` and
`.attestation.sigstore.json` bundles) is attached to the
release. It merges the Rust Cargo graph and the dashboard npm graph from the
lockfile-built SPA bundle, so the embedded browser UI dependencies are covered
by the same signed release evidence. The GHCR image is built with SLSA
`provenance: mode=max` and an embedded SBOM, signed with cosign by digest, and
carries a pushed provenance attestation.

Set these once; every command below uses them:

```sh
VERSION=<version>                               # the release you are verifying
IDENTITY="https://github.com/MuhDur/oraclemcp/.github/workflows/release.yml@refs/tags/v${VERSION}"
OIDC_ISSUER="https://token.actions.githubusercontent.com"
```

`IDENTITY` is the exact release workflow ref that signed the artifacts; cosign
refuses a signature minted by any other identity. The manual
[`docker.yml`](../.github/workflows/docker.yml) recovery path never rewrites an
existing versioned image. Rollback verifies this tag-bound release identity
before it retags the already-attested digest as `latest`. An explicit
byte-identical rebuild adds a second `docker.yml@refs/heads/main` signature whose
`oraclemcp.source_sha`, `oraclemcp.version`, and `oraclemcp.variant`
annotations bind that signature to the checked-out release tag.

On a disconnected verifier, the bundles do not replace Sigstore's root of
trust. Prepare it independently on a connected host with a trusted Cosign v3
binary, then transfer it through the controlled air-gap process:

```sh
cosign trusted-root create --with-default-services --out sigstore-trusted-root.json
```

Add `--trusted-root ./sigstore-trusted-root.json` to both Cosign commands below.
The offline installers enforce the same requirement when Cosign verification is
active; use `--verify require --trusted-root ...` on Unix or
`-Verify require -TrustedRoot ...` on Windows. Treat the trusted root as
independently provisioned trust material, not as a release asset authenticated
by the adjacent checksum.

### 6.1 Checksum (integrity only — not authenticity)

```sh
sha256sum -c "oraclemcp-x86_64-unknown-linux-gnu.tar.gz.sha256"
```

A checksum proves the bytes are intact, not who produced them. The signature
below is what proves authenticity.

### 6.2 Verify a binary archive signature (cosign keyless)

```sh
cosign verify-blob \
  --bundle "oraclemcp-x86_64-unknown-linux-gnu.tar.gz.sigstore.json" \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$OIDC_ISSUER" \
  "oraclemcp-x86_64-unknown-linux-gnu.tar.gz"
```

Successful verification means the archive was signed by the oraclemcp release
workflow at that tag and has not changed since. The same command verifies the
SBOM with `--bundle "oraclemcp-${VERSION}.cdx.json.sigstore.json"`.

### 6.3 Verify binary build provenance (cosign blob attestation)

```sh
cosign verify-blob-attestation \
  --bundle "oraclemcp-x86_64-unknown-linux-gnu.tar.gz.attestation.sigstore.json" \
  --type slsaprovenance1 \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$OIDC_ISSUER" \
  "oraclemcp-x86_64-unknown-linux-gnu.tar.gz"
```

This checks the signed provenance bundle attached to the archive itself. The
installer runs this after the checksum and `cosign verify-blob` checks and
before extracting the binary.

### 6.4 Verify binary build provenance (GitHub attestation)

```sh
gh attestation verify "oraclemcp-x86_64-unknown-linux-gnu.tar.gz" \
  --repo MuhDur/oraclemcp
```

This checks the SLSA provenance predicate that records the source repo, commit,
and workflow that built the archive. It works offline against a downloaded
bundle with `--bundle <file>` once you have fetched it.

### 6.5 Verify the container image (signature + provenance)

```sh
IMAGE="ghcr.io/muhdur/oraclemcp:${VERSION}"

# Keyless signature, bound to the release workflow identity.
cosign verify "$IMAGE" \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$OIDC_ISSUER"

# SLSA build provenance attestation for the image.
gh attestation verify "oci://${IMAGE}" --repo MuhDur/oraclemcp
```

Then resolve and pin the digest you just verified, and run that digest (not the
mutable tag) in production:

```sh
docker buildx imagetools inspect "$IMAGE" --format '{{json .Manifest.Digest}}'
```

### 6.6 Inspect the SBOM

The attached CycloneDX SBOM enumerates every Rust crate and dashboard npm
package compiled or bundled into the release, so you can cross-check it against
your own advisory feed:

```sh
jq -r '.components[] | "\(.purl // .name) \(.version // "")"' "oraclemcp-${VERSION}.cdx.json"
```

The image additionally carries an SBOM attestation you can pull directly:

```sh
cosign download sbom "ghcr.io/muhdur/oraclemcp:${VERSION}"
```

### 6.7 Opt in to signed CI test attestations

The resource-bounded loom lane and the `oracle-free23` lane can emit
`test-attestation/v1` JSONL through the shared
`.github/actions/test-attestation` action. Signing is deliberately off until an
operator provisions both parts of the trust boundary:

1. set the repository variable `ENABLE_TEST_ATTESTATION` to the exact string
   `true`;
2. set the Actions secret `ORACLEMCP_TEST_ATTESTATION_KEY` to 64 or more
   lowercase hexadecimal characters (at least 32 secret bytes); and
3. optionally set `TEST_ATTESTATION_KEY_ID` to the rotatable non-secret key id
   distributed with the verifier trust policy (default `github-actions-v1`).

Distribute the HMAC secret to authorized verifiers through an independent
secret channel. Never commit it, attach it to the workflow artifact, embed it
in the dashboard, or paste it into an argv value. HMAC is symmetric: a verifier
who receives the secret can also forge a document. Public authenticity still
requires the release's asymmetric cosign/Sigstore provenance (§6.2–6.4).

When the opt-in variable is false or absent, the action writes a separate
`test-attestation-status/v1` artifact with `outcome: "SKIP"`, `blocked: true`,
and `attestation_emitted: false`; it does **not** emit an unsigned document that
looks like a K1 attestation. Pull-request contexts follow the same typed
`untrusted-context` path and never consume the secret. If the opt-in is true
but the secret is absent or malformed, the lane fails closed. Therefore an
ordinary green lane plus a SKIP/BLOCKED status is not signed-lane acceptance.

> A release is "verifiable" only when 6.2–6.4 succeed against the **release**
> OIDC identity above. A signature that verifies under any other identity, or a
> provenance that names a different repo/workflow, is not this project's release
> — treat it as untrusted.
