// Unapproved task scope rows: the worker's egress stays closed until an operator
// promotes each one through POST /api/tasks/{id}/scope.
import type { TaskScopeRow } from "@/lib/types";

export type ScopeApproval = {
  key: string;
  kind: TaskScopeRow["kind"];
  value: string;
  label: string;
  inherited: boolean;
};

// Only kinds the worker's egress allowlist reads (company, domain, ip/cidr) return a
// target; approving an icp or keyword row would hide the banner without opening egress.
export function scopeApprovalTarget(row: TaskScopeRow): { kind: TaskScopeRow["kind"]; value: string } | null {
  switch (row.kind) {
    case "company":
      return (row.company_id ?? 0) > 0 ? { kind: row.kind, value: String(row.company_id) } : null;
    case "root_domain":
    case "subdomain":
      return row.domain ? { kind: row.kind, value: row.domain } : null;
    case "ip":
    case "cidr":
      return row.net ? { kind: row.kind, value: row.net } : null;
    default:
      // icp and keyword rows never open egress, so approving them would only hide the banner.
      return null;
  }
}

function canonicalNetValue(raw: string): string {
  const s = raw.trim().toLowerCase();
  if (!s) return "";
  if (s.includes("/")) return s;
  return s.includes(":") ? `${s}/128` : `${s}/32`;
}

// Egress is granted only by an approved, unexpanded row of THIS task (db/task_scope_egress.go);
// an approved row inherited from a source task grants nothing, so it must not mask a pending
// own row. A key approved here still clears identical inherited rows from the list.
export function pendingScopeApprovals(rows: TaskScopeRow[], taskId: string): ScopeApproval[] {
  const ownTaskID = Number(taskId);
  const approved = new Set<string>();
  const approvedNets = new Set<string>();
  for (const row of rows) {
    if (row.task_id !== ownTaskID || row.approved_by_operator !== true || row.expanded === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    approved.add(`${target.kind}:${target.value}`);
    if (target.kind === "ip" || target.kind === "cidr") {
      const net = canonicalNetValue(target.value);
      if (net) approvedNets.add(net);
    }
  }
  const seen = new Set<string>();
  const pending: ScopeApproval[] = [];
  for (const row of rows) {
    if (row.approved_by_operator === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    const key = `${target.kind}:${target.value}`;
    const isNet = target.kind === "ip" || target.kind === "cidr";
    const netKey = isNet ? `net:${canonicalNetValue(target.value)}` : key;
    if (approved.has(key) || (isNet && approvedNets.has(canonicalNetValue(target.value))) || seen.has(netKey)) continue;
    seen.add(netKey);
    pending.push({
      key,
      kind: target.kind,
      value: target.value,
      label: [row.domain, row.net, row.value, row.company_name].find(Boolean) ?? target.value,
      inherited: row.task_id !== ownTaskID,
    });
  }
  return pending;
}
