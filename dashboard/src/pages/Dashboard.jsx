import { useEffect, useState } from "react";
import { api } from "../api";

export default function Dashboard({ onNavigate, orgId }) {
  const [stats, setStats] = useState(null);
  const [err, setErr] = useState(null);

  useEffect(() => {
    async function load() {
      try {
        const orgParam = orgId ? `&org_id=${orgId}` : "";
        const [health, findings, assets] = await Promise.all([
          api.health(),
          api.listFindings(`?limit=500${orgParam}`),
          api.listAssets(`?limit=500${orgParam}`),
        ]);
        setStats({ health, findings: findings.total ?? findings.count, assets: assets.count });
      } catch (e) {
        setErr(e.message);
      }
    }
    load();
  }, [orgId]);

  return (
    <div>
      <h1>Dashboard</h1>
      {err && <div className="error">{err}</div>}
      {!stats && !err && <div className="loading">Loading...</div>}
      {stats && (
        <>
          <div className="stat-row">
            <div className="stat">
              <div className="stat-num">{stats.assets}</div>
              <div className="stat-label">Assets</div>
            </div>
            <div className="stat">
              <div className="stat-num">{stats.findings}</div>
              <div className="stat-label">Findings</div>
            </div>
            <div className="stat">
              <div className="stat-num" style={{ color: stats.health.status === "ok" ? "#4ade80" : "#f87171" }}>
                {stats.health.status === "ok" ? "UP" : "DOWN"}
              </div>
              <div className="stat-label">API Status</div>
              {(stats.health.db || stats.health.redis) && (
                <div style={{ marginTop: 6, fontSize: 11, color: "#64748b", display: "flex", gap: 8, justifyContent: "center" }}>
                  {stats.health.db && (
                    <span style={{ color: stats.health.db === "ok" ? "#4ade80" : "#f87171" }}>
                      db:{stats.health.db === "ok" ? "ok" : "err"}
                    </span>
                  )}
                  {stats.health.redis && (
                    <span style={{ color: stats.health.redis === "ok" ? "#4ade80" : "#f87171" }}>
                      redis:{stats.health.redis === "ok" ? "ok" : "err"}
                    </span>
                  )}
                </div>
              )}
            </div>
          </div>
          <div className="card">
            <h2>Quick Actions</h2>
            <div className="form-row">
              <button className="btn btn-primary" onClick={() => onNavigate("Scans")}>View Scans</button>
              <button className="btn btn-secondary" onClick={() => onNavigate("Findings")}>View Findings</button>
              <button className="btn btn-secondary" onClick={() => onNavigate("Tools")}>Manage Tools</button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
