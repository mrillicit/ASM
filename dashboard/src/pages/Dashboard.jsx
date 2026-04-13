import { useEffect, useState } from "react";
import { api } from "../api";

export default function Dashboard({ onNavigate }) {
  const [stats, setStats] = useState(null);
  const [err, setErr] = useState(null);

  useEffect(() => {
    async function load() {
      try {
        const [health, findings, assets] = await Promise.all([
          api.health(),
          api.listFindings("?limit=500"),
          api.listAssets("?limit=500"),
        ]);
        setStats({ health, findings: findings.count, assets: assets.count });
      } catch (e) {
        setErr(e.message);
      }
    }
    load();
  }, []);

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
