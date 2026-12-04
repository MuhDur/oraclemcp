// Live browser proof for the dashboard scoped-grant revoke (bead pvlqq.15.9).
//
// A real `oraclemcp serve` (built with the `dashboard-bundle` feature, so it
// serves this SPA) runs against the local FREE23 lab. An MCP agent session
// requests and applies a scoped grant on a run-owned table; Chromium pairs the
// dashboard, sees the grant on the Sessions page with its predicate value
// redacted (a canary value never reaches the DOM), revokes it through the
// confirmation dialog, and the agent's next use of the grant is refused
// GRANT_REVOKED.
//
// Opt-in: OMCP_GRANT_REVOKE_LANE=1, OMCP_BIN (bundle build), ORACLEMCP_LIVE_XE=1
// and ORACLEMCP_TEST_DSN/USER/PASSWORD for the FREE23 lab admin account. The
// run-owned schema is created and dropped with python-oracledb.
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join, resolve } from "node:path";
import { randomBytes, randomUUID } from "node:crypto";
import { test, expect, type Page } from "@playwright/test";

const BIN = process.env.OMCP_BIN ?? "";
const ENABLED =
  process.env.OMCP_GRANT_REVOKE_LANE === "1" && process.env.ORACLEMCP_LIVE_XE === "1";
const ARTIFACT_ROOT =
  process.env.OMCP_BROWSER_LANE_ARTIFACT_DIR ?? "../target/e2e/grants-revoke-browser";
const LAB_DSN = "localhost:1523/FREEPDB1";
const PROTOCOL_VERSION = "2025-11-25";

test.skip(!ENABLED, "set OMCP_GRANT_REVOKE_LANE=1 and the FREE23 lab ORACLEMCP_* variables");
test.setTimeout(180_000);

const nonce = randomBytes(8).toString("hex").toUpperCase();
const OWNER = `OMCP_FX_GB_${nonce}`;
const OWNER_PASSWORD = `Gb${nonce}x9`;
const TABLE = "T_GRANT";
const CANARY = `OMCPCANARY${nonce}`;
const UPDATE_SQL = `UPDATE ${OWNER}.${TABLE} SET LABEL = 'agent-touched' WHERE ID >= 1`;

let server: ChildProcess | undefined;
let baseUrl = "";
let runDir = "";
let configPath = "";
let serverLog = "";
let fixtureCreated = false;
let grantReference = "";
let agent: McpAgent | undefined;

const FIXTURE_PY = String.raw`
import os, re, sys, time, oracledb
action, owner = sys.argv[1], sys.argv[2]
assert re.fullmatch(r'OMCP_FX_GB_[0-9A-F]{16}', owner)
dsn = os.environ['ORACLEMCP_TEST_DSN']
assert dsn == 'localhost:1523/FREEPDB1'
conn = oracledb.connect(user=os.environ['ORACLEMCP_TEST_USER'],
                        password=os.environ['ORACLEMCP_TEST_PASSWORD'], dsn=dsn,
                        tcp_connect_timeout=10)
conn.call_timeout = 30000
cur = conn.cursor()
if action == 'create':
    password, canary = os.environ['FX_OWNER_PASSWORD'], os.environ['FX_CANARY']
    cur.execute(f'CREATE USER {owner} IDENTIFIED BY "{password}" DEFAULT TABLESPACE USERS QUOTA 8M ON USERS')
    cur.execute(f'GRANT CREATE SESSION, CREATE TABLE TO {owner}')
    cur.execute(f'GRANT SELECT ANY DICTIONARY TO {owner}')
    cur.execute(f'CREATE TABLE {owner}.T_GRANT (ID NUMBER PRIMARY KEY, TENANT_KEY VARCHAR2(40) NOT NULL, LABEL VARCHAR2(40))')
    cur.executemany(f'INSERT INTO {owner}.T_GRANT (ID, TENANT_KEY, LABEL) VALUES (:1, :2, :3)',
                    [(1, canary, 'in-scope-a'), (2, canary, 'in-scope-b'), (3, 'OTHER_TENANT', 'outside')])
    conn.commit()
elif action == 'rows':
    cur.execute(f'SELECT ID, TENANT_KEY, LABEL FROM {owner}.T_GRANT ORDER BY ID')
    print(repr(cur.fetchall()))
elif action == 'drop':
    deadline = time.monotonic() + 60
    while True:
        try:
            cur.execute(f'DROP USER {owner} CASCADE')
            break
        except oracledb.DatabaseError as error:
            if 'ORA-01940' not in str(error) or time.monotonic() > deadline:
                raise
            time.sleep(0.5)
    cur.execute('SELECT COUNT(*) FROM dba_users WHERE username = :1', [owner])
    assert cur.fetchone()[0] == 0
`;

function fixture(action: "create" | "rows" | "drop"): string {
  return execFileSync("python3", ["-c", FIXTURE_PY, action, OWNER], {
    env: { ...process.env, FX_OWNER_PASSWORD: OWNER_PASSWORD, FX_CANARY: CANARY },
    encoding: "utf8",
    timeout: 120_000
  });
}

async function freeLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const listener = createServer();
    listener.on("error", reject);
    listener.listen(0, "127.0.0.1", () => {
      const address = listener.address();
      if (address === null || typeof address === "string") {
        listener.close(() => reject(new Error("failed to allocate a TCP port")));
        return;
      }
      const port = address.port;
      listener.close(() => resolve(port));
    });
  });
}

function isolatedEnv(): NodeJS.ProcessEnv {
  return {
    ...process.env,
    HOME: join(runDir, "home"),
    XDG_CONFIG_HOME: join(runDir, "config"),
    XDG_STATE_HOME: join(runDir, "state"),
    XDG_CACHE_HOME: join(runDir, "cache"),
    XDG_RUNTIME_DIR: join(runDir, "runtime"),
    ORACLEMCP_CONFIG: configPath,
    OMCP_GRANT_REVOKE_OWNER_PASSWORD: OWNER_PASSWORD
  };
}

function writeConfig(): void {
  for (const dir of ["home", "config", "state", "cache", "runtime"]) {
    mkdirSync(join(runDir, dir), { recursive: true });
  }
  configPath = join(runDir, "oraclemcp.toml");
  const authority = baseUrl.replace("http://", "");
  writeFileSync(
    configPath,
    `schema_version = 2
default_profile = "lab"

[http]
json_response = true
allowed_hosts = ["${authority}"]
allowed_origins = ["${baseUrl}"]

[audit]
path = "${join(runDir, "audit.jsonl")}"
key_ref = "literal:0123456789abcdef0123456789abcdef"
key_id = "grants-revoke-browser"

[[profiles]]
name = "lab"
description = "run-owned FREE23 schema for the grants revoke browser lane"
connect_string = "${LAB_DSN}"
username = "${OWNER}"
credential_ref = "env:OMCP_GRANT_REVOKE_OWNER_PASSWORD"
max_level = "READ_WRITE"
default_level = "READ_ONLY"
`,
    "utf8"
  );
}

async function startServer(): Promise<void> {
  serverLog = join(runDir, "serve.log");
  server = spawn(BIN, ["serve", "--listen", baseUrl.replace("http://", ""), "--allow-no-auth"], {
    env: isolatedEnv(),
    stdio: ["ignore", "pipe", "pipe"]
  });
  server.stdout?.on("data", (chunk) => appendFileSync(serverLog, chunk));
  server.stderr?.on("data", (chunk) => appendFileSync(serverLog, chunk));
  for (let attempt = 0; attempt < 120; attempt += 1) {
    try {
      const res = await fetch(`${baseUrl}/healthz`, { signal: AbortSignal.timeout(1000) });
      if (res.ok) return;
    } catch {
      // still starting
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`oraclemcp serve did not become ready; log=${serverLog}`);
}

/** The JSON-RPC reply for `id`, from a JSON body or an SSE stream's `data:` events. */
async function jsonRpcBody(res: Response, id: number): Promise<unknown> {
  const text = await res.text();
  if (!(res.headers.get("content-type") ?? "").startsWith("text/event-stream")) {
    return JSON.parse(text);
  }
  for (const line of text.split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue;
    const data = line.slice("data:".length).trim();
    if (!data) continue;
    const message = JSON.parse(data) as { id?: number };
    if (message.id === id) return message;
  }
  throw new Error(`missing JSON-RPC response for MCP request ${id}: ${text}`);
}

type ToolReply ={ isError: boolean; payload: Record<string, unknown>; raw: unknown };

class McpAgent {
  private headers = new Headers({
    accept: "application/json, text/event-stream",
    "content-type": "application/json",
    "mcp-protocol-version": PROTOCOL_VERSION
  });
  private nextId = 1;

  private async post(message: object): Promise<Response> {
    return fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: this.headers,
      body: JSON.stringify({ jsonrpc: "2.0", ...message })
    });
  }

  async rpc(method: string, params: object): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    const res = await this.post({ id, method, params });
    expect(res.status, `${method} HTTP status`).toBe(200);
    const reply = (await jsonRpcBody(res, id)) as {
      id: number;
      result?: Record<string, unknown>;
      error?: unknown;
    };
    expect(reply.error, `${method} JSON-RPC error`).toBeUndefined();
    expect(reply.id).toBe(id);
    return reply.result ?? {};
  }

  async open(): Promise<void> {
    const res = await this.post({
      id: this.nextId++,
      method: "initialize",
      params: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "grants-revoke-browser-agent", version: "0.0.0" }
      }
    });
    expect(res.status).toBe(200);
    const sessionId = res.headers.get("mcp-session-id");
    if (!sessionId) throw new Error("initialize did not establish a stateful MCP session");
    this.headers.set("mcp-session-id", sessionId);
    const ready = await this.post({ method: "notifications/initialized" });
    expect(ready.status).toBe(202);
    await this.rpc("tools/list", {});
  }

  async tool(name: string, args: object): Promise<ToolReply> {
    const result = await this.rpc("tools/call", { name, arguments: args });
    let payload = result.structuredContent as Record<string, unknown> | undefined;
    if (!payload) {
      const content = result.content as Array<{ text?: string }> | undefined;
      payload = JSON.parse(content?.[0]?.text ?? "{}");
    }
    return { isError: result.isError === true, payload: payload ?? {}, raw: result };
  }

  async toolOk(name: string, args: object): Promise<Record<string, unknown>> {
    const reply = await this.tool(name, args);
    expect(reply.isError, `${name} failed: ${JSON.stringify(reply.payload)}`).toBe(false);
    return reply.payload;
  }
}

async function pairBrowser(page: Page): Promise<void> {
  const stdout = execFileSync(BIN, ["--json", "dashboard", "--url", baseUrl, "--no-open"], {
    env: isolatedEnv(),
    encoding: "utf8"
  });
  const ticket = JSON.parse(stdout.trim().split("\n").pop() ?? "{}") as {
    url?: string;
    pairing_code?: string;
  };
  expect(ticket.url).toBe(`${baseUrl}/dashboard/pair`);
  expect(ticket.pairing_code).toBeTruthy();
  await page.goto(ticket.url ?? "");
  await page.locator('input[name="pairing_code"]').fill(ticket.pairing_code ?? "");
  const pairing = page.waitForResponse(
    (response) => response.url() === ticket.url && response.request().method() === "POST"
  );
  await page.locator('button[type="submit"]').click();
  expect((await pairing).status(), "pairing form POST redirects with the session cookie").toBe(303);
  await page.waitForURL(`${baseUrl}/`);
}

test.beforeAll(async () => {
  test.setTimeout(180_000);
  expect(BIN, "OMCP_BIN must point at an oraclemcp built with --features dashboard-bundle").toBeTruthy();
  expect(process.env.ORACLEMCP_TEST_DSN).toBe(LAB_DSN);
  baseUrl = `http://127.0.0.1:${await freeLoopbackPort()}`;
  // ORACLEMCP_CONFIG and the audit path must be absolute.
  runDir = resolve(ARTIFACT_ROOT, `run-${Date.now()}-${randomUUID()}`);
  mkdirSync(runDir, { recursive: true });
  fixture("create");
  fixtureCreated = true;
  writeConfig();
  await startServer();

  agent = new McpAgent();
  await agent.open();
  const preview = await agent.toolOk("oracle_request_grant", {
    action: "preview",
    target: { owner: OWNER, table: TABLE },
    verbs: ["UPDATE"],
    columns: ["LABEL"],
    predicate: [{ column: "TENANT_KEY", op: "eq", value: CANARY }],
    max_rows_per_statement: 2,
    max_statements: 3,
    max_total_rows: 5,
    ttl_seconds: 300
  });
  const applied = await agent.toolOk("oracle_request_grant", {
    action: "apply",
    confirm: preview.confirm
  });
  grantReference = String(applied.grant ?? "");
  expect(grantReference).not.toBe("");
  const used = await agent.toolOk("oracle_execute", { sql: UPDATE_SQL, scoped_grant: grantReference });
  expect(used.rows_affected, "the live grant admits its scope").toBe(2);
});

test.afterAll(async () => {
  test.setTimeout(120_000);
  if (server && server.exitCode === null) {
    const exited = new Promise((resolve) => server?.once("exit", resolve));
    server.kill("SIGTERM");
    await Promise.race([exited, new Promise((resolve) => setTimeout(resolve, 10_000))]);
  }
  if (fixtureCreated) {
    fixture("drop");
  }
});

test("operator revokes a live scoped grant from the dashboard and the agent's next use is refused", async ({
  page
}) => {
  await pairBrowser(page);
  await page.goto(`${baseUrl}/sessions`);

  const list = page.getByRole("list", { name: "live scoped grants" });
  const card = list.locator("li[data-grant-id]");
  await expect(card).toHaveCount(1, { timeout: 30_000 });
  await expect(card).toHaveAttribute("data-grant-state", "active");
  await expect(card).toContainText(`${OWNER}.${TABLE}`);
  await expect(card).toContainText("TENANT_KEY");
  await expect(card).toContainText("<redacted:");

  // The canary predicate value and the agent's signed grant never reach the page.
  const html = await page.content();
  const text = await page.locator("body").innerText();
  for (const [label, leaked] of [
    ["predicate canary", CANARY],
    ["signed grant reference", grantReference]
  ]) {
    expect(html.includes(leaked), `${label} present in DOM`).toBe(false);
    expect(text.includes(leaked), `${label} present in rendered text`).toBe(false);
  }

  const revokeRequest = page.waitForRequest(
    (request) => request.url() === `${baseUrl}/operator/v1/grants/revoke` && request.method() === "POST"
  );
  await card.getByRole("button", { name: `Revoke scoped grant on ${OWNER}.${TABLE}` }).click();
  const dialog = page.getByRole("dialog", { name: "Revoke scoped grant" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Revoke grant" }).click();
  const revokeResponse = await (await revokeRequest).response();
  expect(revokeResponse?.status(), "revoke POST").toBe(200);

  await expect(page.getByText("Grant revoked. The agent's next use of it is refused.")).toBeVisible();
  await expect(card).toHaveCount(0, { timeout: 15_000 });
  await expect(page.getByText("No active or suspended scoped grants.")).toBeVisible({ timeout: 15_000 });

  const refused = await agent!.tool("oracle_execute", { sql: UPDATE_SQL, scoped_grant: grantReference });
  expect(refused.isError, "a revoked grant must not execute").toBe(true);
  expect(JSON.stringify(refused.payload)).toContain("GRANT_REVOKED");

  // Every use rolled back and the refused one never ran.
  expect(fixture("rows").trim()).toBe(
    `[(1, '${CANARY}', 'in-scope-a'), (2, '${CANARY}', 'in-scope-b'), (3, 'OTHER_TENANT', 'outside')]`
  );
});
