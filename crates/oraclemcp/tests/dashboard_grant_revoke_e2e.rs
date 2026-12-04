//! Live external-client proof for the dashboard scoped-grant revoke (bead
//! pvlqq.15.9).
//!
//! The built `oraclemcp` binary runs as a separate process with a real
//! Streamable HTTP listener against the local FREE23 lab. An agent session
//! requests and applies a scoped grant on a run-owned table through MCP; an
//! operator pairs the dashboard exactly like a browser (pairing form POST,
//! session cookie, CSRF token, route-scoped action ticket), lists the grant in
//! its redacted shape and revokes it; the agent's next `oracle_execute` with
//! that grant is refused `GRANT_REVOKED`, the table is unchanged, and the
//! audit log holds the operator's revocation record. Nothing here imports the
//! server crate: both clients speak raw HTTP.
//!
//! Requires `ORACLEMCP_LIVE_XE=1` and `ORACLEMCP_TEST_DSN` /
//! `ORACLEMCP_TEST_USER` / `ORACLEMCP_TEST_PASSWORD` naming the administrative
//! account of the disposable FREE23 lab on `localhost:1523/FREEPDB1`. The
//! run-owned schema `OMCP_FX_GR_<nonce>` is dropped at the end, also when an
//! assertion fails.
#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use oraclemcp_db::{OracleConnectOptions, OracleConnection, RustOracleConnection};
use serde_json::{Value, json};

const LAB_DSN: &str = "localhost:1523/FREEPDB1";
const PROTOCOL_VERSION: &str = "2025-11-25";
const OWNER_PASSWORD_ENV: &str = "OMCP_GRANT_REVOKE_E2E_OWNER_PASSWORD";

fn block_on<F, Fut, T>(body: F) -> T
where
    F: FnOnce(Cx) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let reactor = asupersync::runtime::reactor::create_reactor().expect("native reactor");
    let runtime = RuntimeBuilder::current_thread()
        .with_reactor(reactor)
        .build()
        .expect("runtime");
    runtime.block_on(async move { body(Cx::current().expect("current Cx")).await })
}

fn admin_options() -> OracleConnectOptions {
    assert_eq!(
        std::env::var("ORACLEMCP_LIVE_XE").as_deref(),
        Ok("1"),
        "set ORACLEMCP_LIVE_XE=1 and the FREE23 lab ORACLEMCP_TEST_* variables"
    );
    let options = OracleConnectOptions {
        connect_string: std::env::var("ORACLEMCP_TEST_DSN").expect("ORACLEMCP_TEST_DSN"),
        username: Some(std::env::var("ORACLEMCP_TEST_USER").expect("ORACLEMCP_TEST_USER")),
        password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").expect("ORACLEMCP_TEST_PASSWORD")),
        call_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    };
    assert_eq!(
        options.connect_string, LAB_DSN,
        "the run-owned fixture is confined to the local FREE23 lab"
    );
    options
}

/// The run-owned schema, its table and the synthetic predicate canary.
struct Fixture {
    owner: String,
    password: String,
    table: String,
    canary: String,
}

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).expect("nonce");
        let hex = format!("{:016X}", u64::from_be_bytes(nonce));
        Self {
            owner: format!("OMCP_FX_GR_{hex}"),
            password: format!("Gr{hex}x9"),
            table: "T_GRANT".to_owned(),
            canary: format!("OMCPCANARY{hex}"),
        }
    }

    fn qualified(&self) -> String {
        format!("{}.{}", self.owner, self.table)
    }

    fn rows_sql(&self) -> String {
        format!(
            "SELECT ID, TENANT_KEY, LABEL FROM {} ORDER BY ID",
            self.qualified()
        )
    }
}

async fn ddl(cx: &Cx, conn: &RustOracleConnection, sql: &str) {
    conn.execute(cx, sql, &[]).await.unwrap_or_else(|error| {
        let head = sql.split_ascii_whitespace().take(3).collect::<Vec<_>>();
        panic!("fixture {}: {error}", head.join(" "))
    });
}

fn create_fixture(fixture: &Fixture) {
    block_on(|cx| async move {
        let admin = RustOracleConnection::connect(&cx, admin_options())
            .await
            .expect("FREE23 admin connects");
        let version = admin
            .query_rows(
                &cx,
                "SELECT version_full AS v FROM product_component_version WHERE ROWNUM = 1",
                &[],
            )
            .await
            .expect("read database release");
        let version = version.first().and_then(|row| row.text("V")).unwrap_or("");
        assert!(
            version.starts_with("23."),
            "expected FREE 23ai, got {version}"
        );
        let owner = &fixture.owner;
        ddl(&cx, &admin, &format!(
            "CREATE USER {owner} IDENTIFIED BY \"{}\" DEFAULT TABLESPACE USERS QUOTA 8M ON USERS",
            fixture.password
        )).await;
        ddl(
            &cx,
            &admin,
            &format!("GRANT CREATE SESSION, CREATE TABLE TO {owner}"),
        )
        .await;
        // The served relation reads need the same catalog proof W4's owner
        // profiles get.
        ddl(
            &cx,
            &admin,
            &format!("GRANT SELECT ANY DICTIONARY TO {owner}"),
        )
        .await;
        let table = fixture.qualified();
        ddl(&cx, &admin, &format!(
            "CREATE TABLE {table} (ID NUMBER PRIMARY KEY, TENANT_KEY VARCHAR2(40) NOT NULL, LABEL VARCHAR2(40))"
        )).await;
        let canary = &fixture.canary;
        for (id, key, label) in [
            (1, canary.as_str(), "in-scope-a"),
            (2, canary.as_str(), "in-scope-b"),
            (3, "OTHER_TENANT", "outside"),
        ] {
            ddl(
                &cx,
                &admin,
                &format!(
                    "INSERT INTO {table} (ID, TENANT_KEY, LABEL) VALUES ({id}, '{key}', '{label}')"
                ),
            )
            .await;
        }
        admin.commit(&cx).await.expect("commit fixture rows");
        admin.close(&cx).await.expect("close admin");
    });
}

fn read_rows(fixture: &Fixture) -> Vec<(i64, String, String)> {
    let sql = fixture.rows_sql();
    block_on(|cx| async move {
        let admin = RustOracleConnection::connect(&cx, admin_options())
            .await
            .expect("FREE23 admin connects");
        let rows = admin
            .query_rows(&cx, &sql, &[])
            .await
            .expect("re-read fixture rows");
        let out = rows
            .iter()
            .map(|row| {
                (
                    row.parse_i64("ID").expect("ID"),
                    row.text("TENANT_KEY").expect("TENANT_KEY").to_owned(),
                    row.text("LABEL").expect("LABEL").to_owned(),
                )
            })
            .collect();
        admin.close(&cx).await.expect("close admin");
        out
    })
}

/// Drop the run-owned schema. The served sessions end with the server
/// process, but Oracle may need a moment to notice; retry ORA-01940 briefly.
fn drop_fixture(fixture: &Fixture) {
    let owner = fixture.owner.clone();
    block_on(|cx| async move {
        let admin = RustOracleConnection::connect(&cx, admin_options())
            .await
            .expect("FREE23 admin connects for teardown");
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match admin
                .execute(&cx, &format!("DROP USER {owner} CASCADE"), &[])
                .await
            {
                Ok(_) => break,
                Err(error)
                    if error.to_string().contains("ORA-01940") && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(500));
                }
                Err(error) => panic!("drop run-owned schema {owner}: {error}"),
            }
        }
        let left = admin
            .query_rows(
                &cx,
                "SELECT COUNT(*) AS n FROM dba_users WHERE username = :1",
                &[owner.clone().into()],
            )
            .await
            .expect("verify schema dropped");
        assert_eq!(left.first().and_then(|row| row.parse_i64("N")), Some(0));
        admin.close(&cx).await.expect("close admin");
    });
}

/// Isolated operator home for one server process.
struct Home {
    root: PathBuf,
    config: PathBuf,
    audit: PathBuf,
}

impl Home {
    fn new(addr: SocketAddr, fixture: &Fixture) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/dashboard-grant-revoke-e2e")
            .join(format!("{}-{stamp}", std::process::id()));
        for dir in ["state", "runtime", "config", "cache", "tools.d"] {
            fs::create_dir_all(root.join(dir)).expect("create isolated dir");
        }
        let config = root.join("oraclemcp.toml");
        let audit = root.join("audit.jsonl");
        fs::write(
            &config,
            format!(
                r#"schema_version = 2
default_profile = "lab"

[http]
json_response = true
allowed_hosts = ["{addr}"]
allowed_origins = ["http://{addr}"]

[audit]
path = "{audit}"
key_ref = "literal:0123456789abcdef0123456789abcdef"
key_id = "grant-revoke-e2e"

[[profiles]]
name = "lab"
description = "run-owned FREE23 schema for the dashboard grant revoke e2e"
connect_string = "{LAB_DSN}"
username = "{owner}"
credential_ref = "env:{OWNER_PASSWORD_ENV}"
max_level = "READ_WRITE"
default_level = "READ_ONLY"
"#,
                audit = audit.display(),
                owner = fixture.owner,
            ),
        )
        .expect("write config");
        Self {
            root,
            config,
            audit,
        }
    }

    fn command(&self, fixture: &Fixture) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_oraclemcp"));
        cmd.env("ORACLEMCP_CONFIG", &self.config)
            .env("HOME", &self.root)
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_RUNTIME_DIR", self.root.join("runtime"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("ORACLEMCP_TOOLS_DIR", self.root.join("tools.d"))
            .env(OWNER_PASSWORD_ENV, &fixture.password)
            .env_remove("ORACLEMCP_STDIO_TOKEN")
            .env_remove("RUST_LOG");
        cmd
    }
}

struct Serve {
    child: Child,
    stderr: Option<thread::JoinHandle<String>>,
}

impl Drop for Serve {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if let Some(handle) = self.stderr.take()
            && let Ok(text) = handle.join()
            && thread::panicking()
        {
            eprintln!("serve stderr:\n{text}");
        }
    }
}

fn spawn_serve(home: &Home, fixture: &Fixture, addr: SocketAddr) -> Serve {
    let mut child = home
        .command(fixture)
        .args(["serve", "--listen", &addr.to_string(), "--allow-no-auth"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oraclemcp serve");
    let mut pipe = child.stderr.take().expect("stderr");
    let stderr = thread::spawn(move || {
        let mut text = String::new();
        let _ = pipe.read_to_string(&mut text);
        text
    });
    let mut serve = Serve {
        child,
        stderr: Some(stderr),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
            && http(addr, "GET", "/healthz", &[], None).status == 200
        {
            return serve;
        }
        if let Some(status) = serve.child.try_wait().expect("poll serve") {
            let text = serve
                .stderr
                .take()
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            panic!("serve exited early ({status}): {text}");
        }
        assert!(Instant::now() < deadline, "serve never became ready");
        thread::sleep(Duration::from_millis(100));
    }
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The JSON body, or the last JSON `data:` event of an SSE stream.
    fn json(&self) -> Value {
        if self
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/event-stream"))
        {
            return self
                .body
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(str::trim)
                .filter(|data| !data.is_empty())
                .filter_map(|data| serde_json::from_str(data).ok())
                .next_back()
                .unwrap_or_else(|| panic!("no JSON event in SSE body: {}", self.body));
        }
        serde_json::from_str(&self.body)
            .unwrap_or_else(|error| panic!("JSON body ({error}): {}", self.body))
    }
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let (size, tail) = rest.split_once("\r\n").expect("chunk size line");
        let size =
            usize::from_str_radix(size.split(';').next().unwrap().trim(), 16).expect("chunk size");
        if size == 0 {
            return out;
        }
        out.push_str(&tail[..size]);
        rest = &tail[size + 2..];
    }
}

/// One raw HTTP/1.1 exchange on a fresh connection.
fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<(&str, &str)>,
) -> Response {
    let mut request = format!("{method} {path} HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some((content_type, payload)) = body {
        request.push_str(&format!(
            "content-type: {content_type}\r\ncontent-length: {}\r\n\r\n{payload}",
            payload.len()
        ));
    } else {
        request.push_str("\r\n");
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .expect("read timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {raw:?}"));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("no status line: {head}"));
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect();
    let chunked = headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked")
    });
    let body = if chunked {
        dechunk(body)
    } else {
        body.to_owned()
    };
    Response {
        status,
        headers,
        body,
    }
}

/// An MCP client on one stateful Streamable HTTP session.
struct Agent {
    addr: SocketAddr,
    session: String,
    next_id: u64,
}

impl Agent {
    fn connect(addr: SocketAddr) -> Self {
        let init = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "grant-revoke-e2e-agent", "version": "0.0.0" }
            }
        });
        let response = http(
            addr,
            "POST",
            "/mcp",
            &[
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", PROTOCOL_VERSION),
            ],
            Some(("application/json", &init.to_string())),
        );
        assert_eq!(response.status, 200, "initialize: {}", response.body);
        assert_eq!(
            response.json()["result"]["protocolVersion"],
            PROTOCOL_VERSION
        );
        let session = response
            .header("mcp-session-id")
            .expect("stateful MCP session id")
            .to_owned();
        let mut agent = Self {
            addr,
            session,
            next_id: 2,
        };
        let ready = agent.post(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        assert_eq!(ready.status, 202, "initialized: {}", ready.body);
        let tools = agent.rpc("tools/list", json!({}));
        assert!(
            tools["tools"]
                .as_array()
                .is_some_and(|tools| tools.iter().any(|t| t["name"] == "oracle_request_grant")),
            "agent sees oracle_request_grant: {tools}"
        );
        agent
    }

    fn post(&self, message: &Value) -> Response {
        http(
            self.addr,
            "POST",
            "/mcp",
            &[
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", PROTOCOL_VERSION),
                ("mcp-session-id", &self.session),
            ],
            Some(("application/json", &message.to_string())),
        )
    }

    fn rpc(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let response =
            self.post(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        assert_eq!(response.status, 200, "{method}: {}", response.body);
        let reply = response.json();
        assert_eq!(reply["id"], id, "{reply}");
        assert!(
            reply.get("error").is_none(),
            "{method} JSON-RPC error: {reply}"
        );
        reply["result"].clone()
    }

    /// Call one tool; returns `(is_error, structured payload)`.
    fn tool(&mut self, name: &str, arguments: Value) -> (bool, Value) {
        let result = self.rpc("tools/call", json!({"name": name, "arguments": arguments}));
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let payload = match result.get("structuredContent") {
            Some(value) if !value.is_null() => value.clone(),
            _ => result["content"][0]["text"]
                .as_str()
                .and_then(|text| serde_json::from_str(text).ok())
                .unwrap_or_else(|| result.clone()),
        };
        (is_error, payload)
    }

    fn tool_ok(&mut self, name: &str, arguments: Value) -> Value {
        let (is_error, payload) = self.tool(name, arguments);
        assert!(!is_error, "{name} failed: {payload}");
        payload
    }
}

/// A paired dashboard browser session: cookie, CSRF token and action tickets.
struct Operator {
    addr: SocketAddr,
    origin: String,
    cookie: String,
    session: Value,
}

impl Operator {
    fn pair(home: &Home, fixture: &Fixture, addr: SocketAddr) -> Self {
        let origin = format!("http://{addr}");
        let output = home
            .command(fixture)
            .args(["--json", "dashboard", "--url", &origin, "--no-open"])
            .stdin(Stdio::null())
            .output()
            .expect("run oraclemcp dashboard");
        assert!(
            output.status.success(),
            "dashboard pairing ticket: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let ticket: Value = serde_json::from_slice(&output.stdout).expect("dashboard --json");
        let url = ticket["url"].as_str().expect("pairing url");
        let code = ticket["pairing_code"].as_str().expect("pairing code");
        assert_eq!(url, format!("{origin}/dashboard/pair"));
        assert!(!url.contains(code), "pairing URL carries no secret");

        // The browser loads the script-free form, then submits it same-origin.
        let form = http(
            addr,
            "GET",
            "/dashboard/pair",
            &[("sec-fetch-site", "none")],
            None,
        );
        assert_eq!(form.status, 200, "pairing form: {}", form.body);
        assert!(form.body.contains("pairing_code"), "pairing form field");
        let pair = http(
            addr,
            "POST",
            "/dashboard/pair",
            &[("origin", &origin), ("sec-fetch-site", "same-origin")],
            Some((
                "application/x-www-form-urlencoded",
                &format!("pairing_code={code}"),
            )),
        );
        assert_eq!(pair.status, 303, "pairing POST redirects: {}", pair.body);
        let set_cookie = pair.header("set-cookie").expect("dashboard session cookie");
        assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"));
        let cookie = set_cookie
            .split(';')
            .next()
            .expect("cookie pair")
            .trim()
            .to_owned();
        assert!(
            cookie.starts_with("oraclemcp_dashboard_session="),
            "{cookie}"
        );

        let mut operator = Self {
            addr,
            origin,
            cookie,
            session: Value::Null,
        };
        let session = operator.get("/dashboard/session");
        assert_eq!(session.status, 200, "dashboard session: {}", session.body);
        operator.session = session.json();
        operator
    }

    fn get(&self, path: &str) -> Response {
        http(
            self.addr,
            "GET",
            path,
            &[
                ("accept", "application/json"),
                ("cookie", &self.cookie),
                ("sec-fetch-site", "same-origin"),
            ],
            None,
        )
    }

    fn ticket(&self, path: &str) -> String {
        self.session["action_tickets"]
            .as_array()
            .expect("action tickets")
            .iter()
            .find(|ticket| ticket["method"] == "POST" && ticket["path"] == path)
            .and_then(|ticket| ticket["ticket"].as_str())
            .unwrap_or_else(|| panic!("no action ticket for {path}: {}", self.session))
            .to_owned()
    }

    /// POST exactly as the SPA does: same origin, cookie, CSRF header and the
    /// route-scoped action ticket.
    fn post(&self, path: &str, body: &Value, with_ticket: bool) -> Response {
        let csrf_header = self.session["csrf_header"].as_str().expect("csrf header");
        let csrf_token = self.session["csrf_token"].as_str().expect("csrf token");
        let ticket_header = self.session["action_ticket_header"]
            .as_str()
            .expect("ticket header");
        let ticket = self.ticket(path);
        let mut headers = vec![
            ("accept", "application/json"),
            ("origin", self.origin.as_str()),
            ("sec-fetch-site", "same-origin"),
            ("cookie", self.cookie.as_str()),
            (csrf_header, csrf_token),
        ];
        if with_ticket {
            headers.push((ticket_header, ticket.as_str()));
        }
        http(
            self.addr,
            "POST",
            path,
            &headers,
            Some(("application/json", &body.to_string())),
        )
    }
}

fn reserve_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve loopback port");
    listener.local_addr().expect("local addr")
}

fn audit_records(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read audit log {}: {error}", path.display()))
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("audit line is JSON"))
        .collect()
}

fn grant_drop_records(records: &[Value]) -> Vec<&Value> {
    records
        .iter()
        .filter(|record| {
            record["tool"] == "oracle_request_grant"
                && record["db_evidence"]["grant_request"]["action"] == "drop"
        })
        .collect()
}

fn exercise(fixture: &Fixture) {
    let addr = reserve_loopback_addr();
    let home = Home::new(addr, fixture);
    let _serve = spawn_serve(&home, fixture, addr);
    let table = fixture.table.as_str();
    let owner = fixture.owner.as_str();
    let canary = fixture.canary.as_str();

    // Agent: request and apply a scoped grant through MCP.
    let mut agent = Agent::connect(addr);
    let preview = agent.tool_ok(
        "oracle_request_grant",
        json!({
            "action": "preview",
            "target": {"owner": owner, "table": table},
            "verbs": ["UPDATE"],
            "columns": ["LABEL"],
            "predicate": [{"column": "TENANT_KEY", "op": "eq", "value": canary}],
            "max_rows_per_statement": 2,
            "max_statements": 3,
            "max_total_rows": 5,
            "ttl_seconds": 300
        }),
    );
    assert_eq!(preview["action"], "preview", "{preview}");
    let confirm = preview["confirm"].as_str().expect("preview confirmation");
    let applied = agent.tool_ok(
        "oracle_request_grant",
        json!({"action": "apply", "confirm": confirm}),
    );
    assert_eq!(applied["changed"], true, "{applied}");
    let grant = applied["grant"]
        .as_str()
        .expect("signed grant reference")
        .to_owned();
    let update = format!("UPDATE {owner}.{table} SET LABEL = 'agent-touched' WHERE ID >= 1");
    let used = agent.tool_ok(
        "oracle_execute",
        json!({"sql": update, "scoped_grant": grant}),
    );
    assert_eq!(
        used["rows_affected"], 2,
        "the live grant admits its scope: {used}"
    );
    assert_eq!(used["committed"], false, "{used}");

    // Operator: pair like a browser and list grants.
    let operator = Operator::pair(&home, fixture, addr);
    let listed = operator.get("/operator/v1/grants");
    assert_eq!(listed.status, 200, "grants list: {}", listed.body);
    assert!(
        !listed.body.contains(canary),
        "the predicate canary must never reach the list payload: {}",
        listed.body
    );
    assert!(
        !listed.body.contains(&grant),
        "the signed grant reference must never reach the operator: {}",
        listed.body
    );
    assert!(
        !listed.body.contains(confirm),
        "no confirmation token in the list"
    );
    assert!(
        !listed.body.contains(&agent.session),
        "the raw MCP session id is hashed, never echoed"
    );
    let data = listed.json()["data"].clone();
    assert_eq!(data["source"], "scoped_grant_store", "{data}");
    let grants = data["grants"].as_array().expect("grants array");
    assert_eq!(grants.len(), 1, "exactly the agent's grant: {data}");
    let row = &grants[0];
    assert_eq!(row["state"], "active");
    assert_eq!(row["target"]["owner"], owner);
    assert_eq!(row["target"]["object_name"], table);
    assert_eq!(row["verbs"], json!(["UPDATE"]));
    assert_eq!(row["columns"], json!(["LABEL"]));
    assert_eq!(row["approval_mode"], "self_confirmation");
    assert_eq!(row["profile"], "lab");
    assert_eq!(row["remaining_statements"], 2, "{row}");
    let predicate = row["predicate"]
        .as_str()
        .expect("redacted predicate string");
    assert!(
        predicate.contains("TENANT_KEY") && predicate.contains("<redacted:"),
        "predicate keeps its structure with values redacted: {predicate}"
    );
    assert!(
        row["session_id_hash"]
            .as_str()
            .is_some_and(|hash| hash.starts_with("session-sha256:")),
        "{row}"
    );
    let mut keys: Vec<&str> = row
        .as_object()
        .expect("row")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    for forbidden in ["grant", "confirm", "signature", "session_id", "token"] {
        assert!(
            !keys.contains(&forbidden),
            "row field {forbidden} leaks: {keys:?}"
        );
    }
    let grant_id = row["grant_id"]
        .as_str()
        .expect("operator grant id")
        .to_owned();
    let scope_digest = row["scope_digest"]
        .as_str()
        .expect("scope digest")
        .to_owned();

    // A POST without the route-scoped action ticket is refused and changes nothing.
    let unticketed = operator.post(
        "/operator/v1/grants/revoke",
        &json!({"grant_id": grant_id}),
        false,
    );
    assert_eq!(unticketed.status, 401, "{}", unticketed.body);
    assert_eq!(unticketed.json()["error"], "dashboard_auth_required");
    assert_eq!(
        operator.get("/operator/v1/grants").json()["data"]["grants"]
            .as_array()
            .map(Vec::len),
        Some(1),
        "a refused revoke leaves the grant live"
    );

    // Operator revokes the grant.
    let revoked = operator.post(
        "/operator/v1/grants/revoke",
        &json!({"grant_id": grant_id}),
        true,
    );
    assert_eq!(revoked.status, 200, "revoke: {}", revoked.body);
    let revoked = revoked.json()["data"].clone();
    assert_eq!(revoked["status"], "revoked", "{revoked}");
    assert_eq!(revoked["changed"], true, "{revoked}");
    let after = operator.get("/operator/v1/grants");
    assert_eq!(after.status, 200);
    assert_eq!(
        after.json()["data"]["grants"],
        json!([]),
        "a revoked grant is no longer listed"
    );

    // Agent: the next use of that grant is refused before reaching Oracle.
    let (is_error, refused) = agent.tool(
        "oracle_execute",
        json!({"sql": update, "scoped_grant": grant}),
    );
    assert!(is_error, "a revoked grant must not execute: {refused}");
    assert!(
        refused.to_string().contains("GRANT_REVOKED"),
        "refusal names GRANT_REVOKED: {refused}"
    );
    let status = agent.tool_ok("oracle_request_grant", json!({"action": "status"}));
    assert_eq!(status["grants"][0]["state"], "revoked", "{status}");

    // The table never changed (every use rolls back; the refused one never ran).
    let canary_key = canary.to_owned();
    assert_eq!(
        read_rows(fixture),
        vec![
            (1, canary_key.clone(), "in-scope-a".to_owned()),
            (2, canary_key, "in-scope-b".to_owned()),
            (3, "OTHER_TENANT".to_owned(), "outside".to_owned()),
        ]
    );

    // The audit log holds exactly one drop record, the operator's, bound to
    // the listed scope digest. The agent never dropped its grant.
    let records = audit_records(&home.audit);
    let drops = grant_drop_records(&records);
    assert_eq!(drops.len(), 1, "one revocation record: {drops:?}");
    let record = drops[0];
    assert_eq!(
        record["db_evidence"]["grant_request"]["scope_digest"],
        scope_digest
    );
    assert_eq!(record["decision"], "ALLOWED", "{record}");
    assert_eq!(record["outcome"], "SUCCEEDED", "{record}");
    let apply_subject = records
        .iter()
        .find(|r| {
            r["tool"] == "oracle_request_grant"
                && r["db_evidence"]["grant_request"]["action"] == "apply"
        })
        .map(|r| r["subject"].clone())
        .expect("agent apply record");
    assert_ne!(
        record["subject"], apply_subject,
        "the revocation is attributed to the operator, not the agent"
    );
    assert_eq!(record["subject"]["kind"], "local-owner", "{record}");
    assert_eq!(record["subject"]["authn_method"], "loopback", "{record}");
    let raw_audit = fs::read_to_string(&home.audit).expect("audit text");
    assert!(
        !raw_audit.contains(canary),
        "the canary never reaches the audit log"
    );
}

#[test]
#[ignore = "uses the serialized 1523 FREE23 lab: run-owned schema and a real serve process"]
fn dashboard_grant_revoke_e2e() {
    let fixture = Fixture::new();
    create_fixture(&fixture);
    let outcome = catch_unwind(AssertUnwindSafe(|| exercise(&fixture)));
    drop_fixture(&fixture);
    if let Err(panic) = outcome {
        resume_unwind(panic);
    }
}
