import { useEffect, useState } from "react";
import { api } from "../api";

const SEVERITIES = ["", "critical", "high", "medium", "low", "info"];
const TOOLS = ["", "subfinder", "dnsx", "pd-httpx", "naabu", "katana", "nmap", "gowitness", "feroxbuster", "nuclei"];

function severityBadge(s) {
  if (!s) return <span className="badge badge-info">info</span>;
  return <span className={`badge badge-${s.toLowerCase()}`}>{s}</span>;
}

export default function Findings({ orgId }) {
  const [findings, setFindings] = useState([]);
  const [total, setTotal] = useState(0);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(false);
  const [severity, setSeverity] = useState("");
  const [tool, setTool] = useState("");
  const [domain, setDomain] = useState("");
  const [offset, setOffset] = useState(0);
  const LIMIT = 50;

  async function load(sev, t, dom, off) {
    setLoading(true);
    setErr(null);
    try {
      const params = new URLSearchParams();
      if (orgId) params.set("org_id", orgId);
      if (sev) params.set("severity", sev);
      if (t) params.set("tool", t);
      if (dom) params.set("domain", dom);
      params.set("limit", LIMIT);
      params.set("offset", off);
      const qs = params.toString() ? "?" + params.toString() : "";
      const data = await api.listFindings(qs);
      setFindings(data.findings || []);
      setTotal(data.total ?? data.count ?? 0);
    } catch (e) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(severity, tool, domain, 0); setOffset(0); }, [severity, tool, domain, orgId]);

  function prevPage() { const o = Math.max(0, offset - LIMIT); setOffset(o); load(severity, tool, domain, o); }
  function nextPage() { const o = offset + LIMIT; setOffset(o); load(severity, tool, domain, o); }

  return (
    <div>
      <h1>Findings</h1>
      {err && <div className="error">{err}</div>}

      <div className="form-row" style={{ marginBottom: 20 }}>
        <div>
          <label>Severity</label>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s || "All"}</option>)}
          </select>
        </div>
        <div>
          <label>Tool</label>
          <select value={tool} onChange={(e) => setTool(e.target.value)}>
            {TOOLS.map((t) => <option key={t} value={t}>{t || "All"}</option>)}
          </select>
        </div>
        <div>
          <label>Domain</label>
          <input
            type="text"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="e.g. example.com"
            style={{ background: "#1a1d27", border: "1px solid #2d3148", borderRadius: 6, color: "#e2e8f0", padding: "6px 10px", fontSize: 14, width: 180 }}
          />
        </div>
        <div style={{ alignSelf: "flex-end", color: "#64748b", fontSize: 13 }}>
          {total} finding{total !== 1 ? "s" : ""}
        </div>
      </div>

      {loading && <div className="loading">Loading...</div>}

      {!loading && findings.length === 0 && (
        <div className="loading">No findings match the current filter.</div>
      )}

      {!loading && findings.length > 0 && (
        <div className="card">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Tool</th>
                <th>Type</th>
                <th>Title</th>
                <th>Asset</th>
                <th>Confidence</th>
                <th>Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td>{severityBadge(f.severity)}</td>
                  <td>{f.tool_name}</td>
                  <td>{f.finding_type}</td>
                  <td style={{ maxWidth: 320, wordBreak: "break-word" }}>{f.title}</td>
                  <td style={{ fontFamily: "monospace", fontSize: 12, maxWidth: 200, wordBreak: "break-all" }}>{f.asset_value || f.asset_id?.slice(0, 8) + "…"}</td>
                  <td>{f.confidence}</td>
                  <td style={{ whiteSpace: "nowrap" }}>{f.last_seen ? new Date(f.last_seen).toLocaleDateString() : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div style={{ display: "flex", gap: 10, marginTop: 14 }}>
            <button className="btn btn-secondary btn-sm" onClick={prevPage} disabled={offset === 0}>← Prev</button>
            <span style={{ color: "#64748b", fontSize: 13, alignSelf: "center" }}>
              {offset + 1}–{Math.min(offset + LIMIT, offset + findings.length)} of {total}
            </span>
            <button className="btn btn-secondary btn-sm" onClick={nextPage} disabled={offset + LIMIT >= total}>Next →</button>
          </div>
        </div>
      )}
    </div>
  );
}
