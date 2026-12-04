import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";

import { Badge, Button, Surface } from "../components/ui/primitives";
import { ConfirmDialog } from "./confirm-dialog";
import { useDashboardAuthorityPurge } from "./dashboard-lifecycle";
import { dashboardAuthorityIdentity } from "./dashboard-view-state";
import { fetchScopedGrants, revokeScopedGrant, type ScopedGrantsData } from "./grants-client";
import { fetchDashboardSession } from "./operator-client";
import { toScopedGrantRows, type ScopedGrantRowView } from "./presentation-model";

/**
 * A revoke the operator asked for but has not confirmed yet. It is bound to
 * the dashboard authority that opened it, so a session change drops it.
 */
export type ScopedGrantRevokeRequest = {
  grantId: string;
  authority: string;
};

/**
 * The confirmation may only be sent while the same dashboard authority is in
 * force and the grant is still listed as live. Revocation only removes
 * authority, but a stale confirmation must still never fire.
 */
export function scopedGrantRevokeReady(
  request: ScopedGrantRevokeRequest | null,
  authority: string | null,
  data: ScopedGrantsData | null
): boolean {
  return (
    request !== null &&
    authority !== null &&
    request.authority === authority &&
    (data?.grants ?? []).some((grant) => grant.grant_id === request.grantId)
  );
}

export function ScopedGrantsPanel({
  data,
  pending,
  error,
  canRevoke,
  revokingGrantId,
  notice,
  onRevoke
}: {
  data: ScopedGrantsData | null;
  pending: boolean;
  error: unknown;
  canRevoke: boolean;
  revokingGrantId: string | null;
  notice: string | null;
  onRevoke: (grantId: string) => void;
}): React.ReactElement {
  const rows = data ? toScopedGrantRows(data.grants) : [];
  const unavailable = data?.source === "unavailable";
  const status = error
    ? error instanceof Error
      ? error.message
      : "Scoped grants could not be loaded."
    : data === null
      ? pending
        ? "Loading scoped grants."
        : "Scoped grants are unavailable."
      : unavailable
        ? "This server does not expose a scoped-grant store."
        : rows.length === 0
          ? "No active or suspended scoped grants."
          : `${rows.length} live scoped grant${rows.length === 1 ? "" : "s"}.`;
  return (
    <Surface className="overflow-hidden" data-scoped-grants={data?.source ?? "unknown"}>
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--om-border)] px-4 py-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-[var(--om-text-bright)]">
          <KeyRound aria-hidden="true" className="h-4 w-4" />
          Scoped grants
        </h2>
        <span className="text-xs font-semibold text-[var(--om-text-muted)]">
          Revoke only. Grants are requested by agents and cannot be created or widened here.
        </span>
      </header>
      <p
        className="border-b border-[var(--om-border)] px-4 py-3 text-sm font-semibold text-[var(--om-text)]"
        role={error ? "alert" : "status"}
      >
        {status}
      </p>
      {notice ? (
        <p className="border-b border-[var(--om-border)] px-4 py-3 text-sm text-[var(--om-text)]" role="status">
          {notice}
        </p>
      ) : null}
      {rows.length > 0 ? (
        <ul className="grid gap-3 p-4 md:grid-cols-2" aria-label="live scoped grants">
          {rows.map((row) => (
            <ScopedGrantCard
              key={row.grantId}
              row={row}
              canRevoke={canRevoke && revokingGrantId === null}
              revoking={revokingGrantId === row.grantId}
              onRevoke={onRevoke}
            />
          ))}
        </ul>
      ) : null}
    </Surface>
  );
}

function ScopedGrantCard({
  row,
  canRevoke,
  revoking,
  onRevoke
}: {
  row: ScopedGrantRowView;
  canRevoke: boolean;
  revoking: boolean;
  onRevoke: (grantId: string) => void;
}): React.ReactElement {
  const facts: Array<[string, string]> = [
    ["Profile", row.profile],
    ["Lane", row.lane],
    ["Subject", row.subject],
    ["Verbs", row.verbs],
    ["Columns", row.columns],
    ["Predicate", row.predicate],
    ["Rows", row.rows],
    ["Statements", row.statements],
    ["TTL left", row.ttl],
    ["Approval", row.approval]
  ];
  return (
    <li
      className="rounded-md border border-[var(--om-border)] bg-[var(--om-surface)] p-4"
      data-grant-id={row.grantId}
      data-grant-state={row.state}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-mono text-sm font-semibold text-[var(--om-text-bright)]">{row.target}</p>
        <Badge tone={row.tone}>{row.stateLabel}</Badge>
      </div>
      <dl className="mt-3 grid gap-1 text-xs">
        {facts.map(([label, value]) => (
          <div key={label} className="grid grid-cols-[7rem_minmax(0,1fr)] gap-2">
            <dt className="font-semibold text-[var(--om-text-muted)]">{label}</dt>
            <dd className="break-words font-mono text-[var(--om-text)]">{value}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-3 flex justify-end">
        <Button
          type="button"
          variant="danger"
          disabled={!canRevoke || revoking}
          onClick={() => onRevoke(row.grantId)}
          aria-label={`Revoke scoped grant on ${row.target}`}
        >
          {revoking ? "Revoking" : "Revoke"}
        </Button>
      </div>
    </li>
  );
}

/**
 * Live scoped grants with a confirmed, revoke-only action. Revocation only
 * removes authority; this section has no way to create, extend or widen a
 * grant (the server exposes no such route).
 */
export function ScopedGrantsSection(): React.ReactElement {
  const queryClient = useQueryClient();
  const [pendingRevoke, setPendingRevoke] = React.useState<ScopedGrantRevokeRequest | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);
  const session = useQuery({
    queryKey: ["dashboard-session"],
    queryFn: fetchDashboardSession,
    staleTime: 60_000,
    refetchInterval: 60_000,
    retry: 1
  });
  const grants = useQuery({
    queryKey: ["scoped-grants"],
    queryFn: () => fetchScopedGrants(),
    refetchInterval: 5_000
  });
  const sessionAuthority = dashboardAuthorityIdentity(
    session.status === "success" ? session.data : undefined
  );
  const purge = React.useCallback(() => {
    setPendingRevoke(null);
    setNotice(null);
  }, []);
  useDashboardAuthorityPurge(sessionAuthority, purge);
  const grantData = grants.status === "success" ? grants.data.data : null;
  const revokeMutation = useMutation({
    mutationFn: async (request: ScopedGrantRevokeRequest) => {
      if (!session.data || !sessionAuthority || request.authority !== sessionAuthority) {
        throw new Error("dashboard session is not ready");
      }
      return revokeScopedGrant(session.data, request.grantId);
    },
    onSuccess: (response, request) => {
      void queryClient.invalidateQueries({ queryKey: ["scoped-grants"] });
      if (request.authority !== sessionAuthority) {
        return;
      }
      setNotice(
        response.data.status === "expired"
          ? "That grant had already expired."
          : "Grant revoked. The agent's next use of it is refused."
      );
    },
    onError: (error, request) => {
      if (request.authority !== sessionAuthority) {
        return;
      }
      setNotice(error instanceof Error ? error.message : "Revoke failed.");
    }
  });
  const canRevoke =
    session.status === "success" && sessionAuthority !== null && !revokeMutation.isPending;
  const confirmRevoke = (): void => {
    const request = pendingRevoke;
    setPendingRevoke(null);
    if (request && scopedGrantRevokeReady(request, sessionAuthority, grantData)) {
      revokeMutation.mutate(request);
    } else if (request) {
      setNotice("The grant list or dashboard session changed. Review the grant and revoke it again.");
    }
  };
  return (
    <>
      {pendingRevoke ? (
        <ConfirmDialog
          id="grant-revoke"
          title="Revoke scoped grant"
          body={
            <>
              Revoke grant{" "}
              <span className="font-mono font-semibold text-[var(--om-text-bright)]">
                {pendingRevoke.grantId}
              </span>
              ? The agent's next statement that uses it is refused. This cannot be undone; the
              agent has to request a new grant.
            </>
          }
          confirmLabel="Revoke grant"
          confirmVariant="danger"
          busy={revokeMutation.isPending}
          onCancel={() => setPendingRevoke(null)}
          onConfirm={confirmRevoke}
        />
      ) : null}
      <ScopedGrantsPanel
        data={grantData}
        pending={grants.status === "pending"}
        error={grants.error}
        canRevoke={canRevoke}
        revokingGrantId={revokeMutation.isPending ? revokeMutation.variables?.grantId ?? null : null}
        notice={notice}
        onRevoke={(grantId) => {
          if (!sessionAuthority) {
            return;
          }
          setNotice(null);
          setPendingRevoke({ grantId, authority: sessionAuthority });
        }}
      />
    </>
  );
}
