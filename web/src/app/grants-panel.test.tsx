import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ScopedGrantsPanel, scopedGrantRevokeReady } from "./grants-panel";
import { revokeScopedGrant, type ScopedGrantView, type ScopedGrantsData } from "./grants-client";
import type { DashboardSession } from "./operator-client";

const CANARY = "OMCP-CANARY-7731";

const session: DashboardSession = {
  csrf_token: "csrf",
  csrf_header: "x-oraclemcp-csrf",
  action_ticket_header: "x-oraclemcp-action-ticket",
  expires_unix: 4_102_444_800,
  action_tickets: [
    { method: "POST", path: "/operator/v1/grants/revoke", ticket: "revoke-ticket" }
  ]
};

function grant(overrides: Partial<ScopedGrantView> = {}): ScopedGrantView {
  return {
    grant_id: "sgrant-42-0.0",
    state: "active",
    suspend_reason: null,
    approval_mode: "self_confirmation",
    profile: "dev",
    lane_id: "lane-7",
    session_id_hash: "session-sha256:abc",
    subject_id_hash: "subject-sha256:def",
    grant_generation: 1,
    target: { owner: "OMCP_FX_T159", object_name: "ORDERS", edition: null },
    verbs: ["UPDATE"],
    columns: ["STATUS"],
    predicate: "TENANT = <redacted:TEXT>",
    limits: { max_rows_per_statement: 2, max_statements: 3, max_total_rows: 5 },
    remaining_rows: 4,
    remaining_statements: 2,
    remaining_ttl_ms: 125_000,
    ttl_ms: 300_000,
    commit_allowed: false,
    required_level: "READ_WRITE",
    scope_digest: "digest",
    shape_digest: "shape",
    ...overrides
  };
}

function data(grants: ScopedGrantView[]): ScopedGrantsData {
  return { source: "scoped_grant_store", grants };
}

function render(props: Partial<Parameters<typeof ScopedGrantsPanel>[0]> = {}): string {
  return renderToStaticMarkup(
    <ScopedGrantsPanel
      data={null}
      pending={false}
      error={null}
      canRevoke
      revokingGrantId={null}
      notice={null}
      onRevoke={() => undefined}
      {...props}
    />
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("scoped grants panel", () => {
  it("renders loading, error, unavailable and empty states honestly", () => {
    expect(render({ pending: true })).toContain("Loading scoped grants.");
    expect(render({ error: new Error("operator API down") })).toContain("operator API down");
    expect(render({ data: { source: "unavailable", grants: [] } })).toContain(
      "does not expose a scoped-grant store"
    );
    const empty = render({ data: data([]) });
    expect(empty).toContain("No active or suspended scoped grants.");
    expect(empty).not.toContain("data-grant-id");
    // There is no create, extend or widen control anywhere on the panel.
    for (const markup of [empty, render({ data: data([grant()]) })]) {
      expect(markup).not.toMatch(/>(Create|Extend|Widen|Request|Grant access)</);
    }
  });

  it("renders every listed grant with redacted predicate structure", () => {
    const markup = render({
      data: data([
        grant(),
        grant({
          grant_id: "sgrant-42-1.1",
          state: "suspended",
          suspend_reason: "target_drift",
          lane_id: null,
          verbs: ["DELETE"],
          columns: []
        })
      ])
    });
    expect(markup).toContain('data-grant-id="sgrant-42-0.0"');
    expect(markup).toContain('data-grant-state="suspended"');
    expect(markup).toContain("OMCP_FX_T159.ORDERS");
    expect(markup).toContain("TENANT = &lt;redacted:TEXT&gt;");
    expect(markup).toContain("suspended (target_drift)");
    expect(markup).toContain("4 of 5 rows left (max 2 per statement)");
    expect(markup).toContain("2 of 3 statements left");
    expect(markup).toContain("2m 5s");
    expect(markup).toContain("Agent self-confirmed (no human approval)");
    // Without a lane the row shows the session hash, never a raw session id.
    expect(markup).toContain("session-sha256:abc");
    expect(markup).toContain("2 live scoped grants.");
  });

  it("never renders a predicate value even if a payload carries one", () => {
    // A value-bearing field the server must never send: the display projection
    // drops every field it does not explicitly render.
    const leaky = {
      ...grant(),
      raw_predicate: `TENANT = '${CANARY}'`,
      grant: `sgr1.${CANARY}`
    } as ScopedGrantView;
    const markup = render({ data: data([leaky]) });
    expect(markup).toContain("&lt;redacted:TEXT&gt;");
    expect(markup).not.toContain(CANARY);
    expect(markup).not.toContain("sgr1.");
  });

  it("disables revoke without an authority and marks the grant being revoked", () => {
    const blocked = render({ data: data([grant()]), canRevoke: false });
    expect(blocked).toMatch(/<button[^>]*disabled=""[^>]*>Revoke<\/button>/);
    const revoking = render({ data: data([grant()]), revokingGrantId: "sgrant-42-0.0" });
    expect(revoking).toContain(">Revoking</button>");
    const ready = render({ data: data([grant()]), notice: "Grant revoked." });
    expect(ready).toMatch(/<button[^>]*>Revoke<\/button>/);
    expect(ready).not.toMatch(/<button[^>]*disabled=""[^>]*>Revoke<\/button>/);
    expect(ready).toContain("Grant revoked.");
  });

  it("sends a confirmed revoke only for the same authority and a still-listed grant", () => {
    const listed = data([grant()]);
    const request = { grantId: "sgrant-42-0.0", authority: "dash-a" };
    expect(scopedGrantRevokeReady(request, "dash-a", listed)).toBe(true);
    expect(scopedGrantRevokeReady(null, "dash-a", listed)).toBe(false);
    expect(scopedGrantRevokeReady(request, null, listed)).toBe(false);
    expect(scopedGrantRevokeReady(request, "dash-b", listed)).toBe(false);
    expect(scopedGrantRevokeReady(request, "dash-a", data([]))).toBe(false);
    expect(scopedGrantRevokeReady(request, "dash-a", null)).toBe(false);
  });

  it("posts revoke with only the grant id, CSRF header and its route ticket", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          protocol_version: "operator.v1",
          schema_version: 1,
          route: "/operator/v1/grants/revoke",
          redaction_level: "operator_redacted",
          data: { status: "revoked", grant_id: "sgrant-42-0.0", revoked: true, changed: true }
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      )
    );
    vi.stubGlobal("fetch", fetchMock);

    const response = await revokeScopedGrant(session, "sgrant-42-0.0");

    expect(response.data.status).toBe("revoked");
    expect(fetchMock).toHaveBeenCalledWith(
      "/operator/v1/grants/revoke",
      expect.objectContaining({
        method: "POST",
        credentials: "same-origin",
        headers: expect.objectContaining({
          "x-oraclemcp-csrf": "csrf",
          "x-oraclemcp-action-ticket": "revoke-ticket"
        }),
        body: JSON.stringify({ grant_id: "sgrant-42-0.0" })
      })
    );
  });
});
