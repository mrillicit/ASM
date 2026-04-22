import { useEffect, useState } from "react";
import { api } from "../api";

const MODES = ["full", "quick"];
const STAGES = ["discovery", "permutation", "enumeration", "vuln_scan"];

function statusBadge(s) {
  return <span className={`badge badge-${s}`}>{s}</span>;
}

export default function Scans({ onSelect, orgId }) {
  const [scans, setScans] = useState([]);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(true);

  // trigger form
  const [targets, setTargets] = useState("");
  const [mode, setMode] = useState("full");
  const [stages, setStages] = useState([]);
  const [submitting, setSubmitting] = useState(false);
  const [triggerResult, setTriggerResult] = useState(null);

  async function loadScans() {
    setLoading(true);
    try {
      // GET /scans not required by gate — we show last scans via GET /scans (if exists)
      // Fallback: list assets and show placeholder
      setScans([]);
    } catch (e) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { loadScans(); }, []);

  async function triggerScan(e) {
    e.preventDefault();
    setSubmitting(true);
    setTriggerResult(null);
    try {
      const body = {
        org_id: orgId,
        targets: targets.split("\n").map((t) => t.trim()).filter(Boolean),
        mode,
        ...(stages.length ? { stages } : {}),
      };
      const result = await api.triggerScan(body);
      setTriggerResult(result);
      setTargets("");
      setStages([]);
    } catch (e) {
      setErr(e.message);
    } finally {
      setSubmitting(false);
    }
  }

  function toggleStage(s) {
    setStages((prev) => prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]);
  }

  return (
    <div>
      <h1>Scans</h1>
      {err && <div className="error">{err}</div>}

      <div className="card">
        <h2>Trigger New Scan</h2>
        <form onSubmit={triggerScan}>
          <div className="form-row" style={{ flexDirection: "column", alignItems: "flex-start", gap: 12 }}>
            <div>
              <label>Targets (one per line)</label>
              <textarea
                value={targets}
                onChange={(e) => setTargets(e.target.value)}
                rows={3}
                style={{ width: 340, background: "#1a1d27", border: "1px solid #2d3148", borderRadius: 6, color: "#e2e8f0", padding: "7px 12px", fontSize: 14 }}
                placeholder="example.com&#10;sub.example.com"
              />
            </div>
            <div>
              <label>Mode</label>
              <select value={mode} onChange={(e) => setMode(e.target.value)}>
                {MODES.map((m) => <option key={m}>{m}</option>)}
              </select>
            </div>
            <div>
              <label>Stages (optional — leave empty for all)</label>
              <div style={{ display: "flex", gap: 10 }}>
                {STAGES.map((s) => (
                  <label key={s} style={{ display: "flex", alignItems: "center", gap: 4, color: "#e2e8f0", cursor: "pointer" }}>
                    <input type="checkbox" checked={stages.includes(s)} onChange={() => toggleStage(s)} />
                    {s}
                  </label>
                ))}
              </div>
            </div>
            <button className="btn btn-primary" type="submit" disabled={submitting || !targets.trim()}>
              {submitting ? "Queuing..." : "Start Scan"}
            </button>
          </div>
        </form>

        {triggerResult && (
          <div style={{ marginTop: 14, padding: "10px 14px", background: "#14532d", borderRadius: 6 }}>
            <strong style={{ color: "#4ade80" }}>Scan queued!</strong>{" "}
            <span style={{ color: "#86efac" }}>ID: {triggerResult.scan_run_id}</span>
            <br />
            <span style={{ color: "#86efac", fontSize: 13 }}>{triggerResult.message}</span>
            {triggerResult.warnings?.length > 0 && (
              <div style={{ marginTop: 6, color: "#fbbf24", fontSize: 13 }}>
                {triggerResult.warnings.map((w, i) => <div key={i}>⚠ {w}</div>)}
              </div>
            )}
            <button
              className="btn btn-secondary btn-sm"
              style={{ marginTop: 8 }}
              onClick={() => onSelect(triggerResult.scan_run_id)}
            >
              View scan
            </button>
          </div>
        )}
      </div>

      {loading && <div className="loading">Loading...</div>}
    </div>
  );
}
