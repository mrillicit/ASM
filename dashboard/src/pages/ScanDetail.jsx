import { useEffect, useState } from "react";
import { api } from "../api";

function statusBadge(s) {
  return <span className={`badge badge-${s}`}>{s}</span>;
}

function severityBadge(s) {
  if (!s) return <span className="badge badge-info">info</span>;
  return <span className={`badge badge-${s.toLowerCase()}`}>{s}</span>;
}

export default function ScanDetail({ id, onBack }) {
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const [scanData, findingsData] = await Promise.all([
          api.getScan(id),
          api.getScanFindings(id),
        ]);
        setScan(scanData);
        setFindings(findingsData.findings || []);
      } catch (e) {
        setErr(e.message);
      } finally {
        setLoading(false);
      }
    }
    load();
    const interval = setInterval(async () => {
      try {
        const s = await api.getScan(id);
        setScan(s);
        if (s.status === "completed" || s.status === "failed") clearInterval(interval);
      } catch {}
    }, 5000);
    return () => clearInterval(interval);
  }, [id]);

  if (loading) return <div className="loading">Loading...</div>;

  return (
    <div>
      <span className="back-link" onClick={onBack}>← Back to Scans</span>
      <h1>Scan Detail</h1>
      {err && <div className="error">{err}</div>}

      {scan && (
        <div className="card" style={{ marginBottom: 20 }}>
          <table>
            <tbody>
              <tr><td style={{ color: "#64748b", width: 140 }}>ID</td><td style={{ fontFamily: "monospace", fontSize: 13 }}>{scan.scan_run_id}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Status</td><td>{statusBadge(scan.status)}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Mode</td><td>{scan.mode}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Total Findings</td><td>{scan.total_findings}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Created</td><td>{scan.created_at ? new Date(scan.created_at).toLocaleString() : "—"}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Started</td><td>{scan.started_at ? new Date(scan.started_at).toLocaleString() : "—"}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Finished</td><td>{scan.finished_at ? new Date(scan.finished_at).toLocaleString() : "—"}</td></tr>
            </tbody>
          </table>
        </div>
      )}

      <h2>Findings ({findings.length})</h2>
      {findings.length === 0 ? (
        <div className="loading">No findings yet.</div>
      ) : (
        <div className="card">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Tool</th>
                <th>Type</th>
                <th>Title</th>
                <th>Confidence</th>
                <th>First Seen</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td>{severityBadge(f.severity)}</td>
                  <td>{f.tool_name}</td>
                  <td>{f.finding_type}</td>
                  <td style={{ maxWidth: 360, wordBreak: "break-word" }}>{f.title}</td>
                  <td>{f.confidence}</td>
                  <td style={{ whiteSpace: "nowrap" }}>{f.first_seen ? new Date(f.first_seen).toLocaleDateString() : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
