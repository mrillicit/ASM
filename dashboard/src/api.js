const BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";
const KEY = import.meta.env.VITE_API_KEY || "";

const headers = () => ({ "X-API-Key": KEY, "Content-Type": "application/json" });

async function req(path, opts = {}) {
  const res = await fetch(`${BASE}${path}`, { headers: headers(), ...opts });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

export const api = {
  health: () => req("/health"),
  // Orgs
  listOrgs: () => req("/orgs"),
  createOrg: (name) => req("/orgs", { method: "POST", body: JSON.stringify({ name }) }),
  // Scans
  listScans: () => req("/scans"),
  getScan: (id) => req(`/scans/${id}`),
  triggerScan: (body) => req("/scans", { method: "POST", body: JSON.stringify(body) }),
  getScanFindings: (id, params = "") => req(`/scans/${id}/findings${params}`),
  getScanTargets: (id, orgId) => req(`/scans/${id}/targets${orgId ? `?org_id=${orgId}` : ""}`),
  getScanToolSummary: (id) => req(`/scans/${id}/tool_summary`),
  // Assets
  listAssets: (params = "") => req(`/assets${params}`),
  seedAssets: (body) => req("/assets", { method: "POST", body: JSON.stringify(body) }),
  getAssetFindings: (id) => req(`/assets/${id}/findings`),
  // Findings
  listFindings: (params = "") => req(`/findings${params}`),
  updateFindingStatus: (id, status, orgId) => req(`/findings/${id}/status${orgId ? `?org_id=${orgId}` : ""}`, { method: "PATCH", body: JSON.stringify({ status }) }),
  // Tools
  listTools: () => req("/tools"),
  patchTool: (name, enabled) => req(`/tools/${name}`, { method: "PATCH", body: JSON.stringify({ enabled }) }),
};
