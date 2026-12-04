// Scoped-grant operator calls (bead pvlqq.15.9): list redacted grants and
// revoke one. There is deliberately no call that creates or widens a grant.
import {
  operatorGet,
  operatorPost,
  type DashboardSession,
  type OperatorQueryContext,
  type OperatorResponse
} from "./operator-client";

/**
 * One live scoped grant as `/operator/v1/grants` lists it. The server sends
 * only the redacted scope: `predicate` is the predicate structure with every
 * value rendered `<redacted:KIND>`; the session id is hashed; no signed grant
 * reference or confirmation token is ever part of this payload.
 */
export type ScopedGrantView = {
  grant_id: string;
  state: "active" | "suspended";
  suspend_reason: string | null;
  approval_mode: string;
  profile: string;
  lane_id: string | null;
  session_id_hash: string;
  subject_id_hash: string;
  grant_generation: number;
  target: { owner: string; object_name: string; edition: string | null };
  verbs: string[];
  columns: string[];
  predicate: string;
  limits: { max_rows_per_statement: number; max_statements: number; max_total_rows: number };
  remaining_rows: number;
  remaining_statements: number;
  remaining_ttl_ms: number;
  ttl_ms: number;
  commit_allowed: boolean;
  required_level: string;
  scope_digest: string;
  shape_digest: string;
};

export type ScopedGrantsData = {
  source: "scoped_grant_store" | "unavailable";
  grants: ScopedGrantView[];
};

export type ScopedGrantRevokeData = {
  status: "revoked" | "expired";
  grant_id: string;
  revoked: boolean;
  changed: boolean;
  approval_mode?: string;
};

export async function fetchScopedGrants(
  context: OperatorQueryContext = {}
): Promise<OperatorResponse<ScopedGrantsData>> {
  return operatorGet("/operator/v1/grants", context);
}

/** Revoke one scoped grant. The route only removes authority; it takes no scope. */
export async function revokeScopedGrant(
  session: DashboardSession,
  grantId: string
): Promise<OperatorResponse<ScopedGrantRevokeData>> {
  return operatorPost("/operator/v1/grants/revoke", session, {
    grant_id: grantId
  });
}
