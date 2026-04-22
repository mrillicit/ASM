import { useEffect, useState } from "react";
import { api } from "../api";

function statusBadge(s) {
  return <span className={`badge badge-${s}`}>{s}</span>;
}

function severityBadge(s) {
  if (!s) return <span className="badge badge-info">info</span>;
  return <span className={`badge badge-${s.toLowerCase()}`}>{s}</span>;
}

function formatDuration(duration_s, status) {
  if (duration_s == null) {
    if (status === "running") {
      return (
        <span style={{ display: "inline-flex", alignItems: "center", gap: 5, color: "#60a5fa" }}>
          <span
            style={{
              width: 8,
              height: 8,
              borderRadius: "50%",
              background: "#60a5fa",
              display: "inline-block",
              animation: "pulse-running 1.4s ease-in-out infinite",
            }}
          />
          running…
        </span>
      );
    }
    return <span style={{ color: "#64748b" }}>—</span>;
  }
  if (duration_s < 60) return <span style={{ color: "#94a3b8" }}>{duration_s}s</span>;
  const m = Math.floor(duration_s / 60);
  const s = duration_s % 60;
  return <span style={{ color: "#94a3b8" }}>{m}m {s}s</span>;
}

const STAGE_ORDER = ["discovery", "permutation", "enumeration", "vuln_scan"];

const SEVERITY_COLORS = {
  critical: { bg: "#ef4444", text: "#fff" },
  high: { bg: "#f97316", text: "#fff" },
  medium: { bg: "#eab308", text: "#000" },
  low: { bg: "#3b82f6", text: "#fff" },
  info: { bg: "#64748b", text: "#fff" },
};
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

const BREAKDOWN_LIMIT = 25;

export default function ScanDetail({ id, onBack, orgId }) {
  const [scan, setScan] = useState(null);
  const [toolSummary, setToolSummary] = useState([]);
  const [findings, setFindings] = useState([]);
  const [targets, setTargets] = useState([]);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState("tools"); // tools | findings | targets
  const [toolFilter, setToolFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [domainFilter, setDomainFilter] = useState("");
  const [findingsTotal, setFindingsTotal] = useState(0);
  const [findingsOffset, setFindingsOffset] = useState(0);
  const FINDINGS_LIMIT = 50;

  // Per-scan findings breakdown state (tools tab section)
  const [breakdownFindings, setBreakdownFindings] = useState([]);
  const [breakdownTotal, setBreakdownTotal] = useState(0);
  const [breakdownOffset, setBreakdownOffset] = useState(0);
  const [breakdownSeverityCounts, setBreakdownSeverityCounts] = useState({});
  const [breakdownLoading, setBreakdownLoading] = useState(false);

  async function loadBreakdownFindings(off = 0) {
    setBreakdownLoading(true);
    try {
      const params = new URLSearchParams();
      params.set("limit", BREAKDOWN_LIMIT);
      params.set("offset", off);
      const data = await api.getScanFindings(id, "?" + params.toString());
      setBreakdownFindings(data.findings || []);
      setBreakdownTotal(data.total ?? data.count ?? 0);

      // Build severity counts from all findings returned (re-use full list when offset=0 for accuracy,
      // but also accumulate from whatever the API returns at the summary level if available)
      if (data.severity_counts) {
        setBreakdownSeverityCounts(data.severity_counts);
      } else if (off === 0) {
        // Count from the first page only as a best-effort summary
        const counts = {};
        (data.findings || []).forEach((f) => {
          const sev = (f.severity || "info").toLowerCase();
          counts[sev] = (counts[sev] || 0) + 1;
        });
        setBreakdownSeverityCounts(counts);
      }
    } catch {
      // non-fatal — breakdown section stays empty
    } finally {
      setBreakdownLoading(false);
    }
  }

  async function loadFindings(t, s, dom, off = 0) {
    const params = new URLSearchParams();
    if (orgId) params.set("org_id", orgId);
    if (t) params.set("tool", t);
    if (s) params.set("severity", s);
    if (dom) params.set("domain", dom);
    params.set("limit", FINDINGS_LIMIT);
    params.set("offset", off);
    const qs = params.toString() ? "?" + params.toString() : "";
    const data = await api.getScanFindings(id, qs);
    setFindings(data.findings || []);
    setFindingsTotal(data.total ?? data.count ?? 0);
  }

  useEffect(() => {
    async function load() {
      try {
        const [scanData, summaryData, targetsData] = await Promise.all([
          api.getScan(id),
          api.getScanToolSummary(id),
          api.getScanTargets(id, orgId),
        ]);
        setScan(scanData);
        setToolSummary(summaryData.tools || []);
        setTargets(targetsData.targets || []);
        await loadFindings("", "", "");
        if (scanData.status === "completed") {
          await loadBreakdownFindings(0);
        }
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
        // Always refresh tool summary while scan is active so timing/status stay live
        const sum = await api.getScanToolSummary(id);
        setToolSummary(sum.tools || []);
        if (s.status === "completed" || s.status === "failed") {
          clearInterval(interval);
          const tgt = await api.getScanTargets(id, orgId);
          setTargets(tgt.targets || []);
          await loadFindings(toolFilter, severityFilter, domainFilter);
          if (s.status === "completed") {
            await loadBreakdownFindings(0);
          }
        }
      } catch {}
    }, 5000);
    return () => clearInterval(interval);
  }, [id]);

  useEffect(() => {
    if (!loading) { setFindingsOffset(0); loadFindings(toolFilter, severityFilter, domainFilter, 0); }
  }, [toolFilter, severityFilter, domainFilter]);

  if (loading) return <div className="loading">Loading...</div>;

  const toolNames = [...new Set(toolSummary.map((t) => t.tool_name))].sort();
  const seedTargets = targets.filter((t) => t.origin === "seed");
  const discoveredTargets = targets.filter((t) => t.origin === "discovered");

  // Group tool summary by stage
  const byStage = STAGE_ORDER.reduce((acc, s) => {
    acc[s] = toolSummary.filter((t) => t.stage === s);
    return acc;
  }, {});

  return (
    <div>
      <span className="back-link" onClick={onBack}>← Back to Scans</span>
      <h1>Scan Detail</h1>
      {err && <div className="error">{err}</div>}

      {/* Scan metadata card */}
      {scan && (
        <div className="card" style={{ marginBottom: 20 }}>
          <table>
            <tbody>
              <tr><td style={{ color: "#64748b", width: 140 }}>ID</td><td style={{ fontFamily: "monospace", fontSize: 13 }}>{scan.scan_run_id}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Status</td><td>{statusBadge(scan.status)}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Mode</td><td>{scan.mode}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Targets</td><td>{seedTargets.map((t) => t.value).join(", ") || "—"}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Total Findings</td><td><strong>{scan.total_findings}</strong></td></tr>
              <tr><td style={{ color: "#64748b" }}>Started</td><td>{scan.started_at ? new Date(scan.started_at).toLocaleString() : "—"}</td></tr>
              <tr><td style={{ color: "#64748b" }}>Finished</td><td>{scan.finished_at ? new Date(scan.finished_at).toLocaleString() : "—"}</td></tr>
            </tbody>
          </table>
        </div>
      )}

      {/* Tabs */}
      <div style={{ display: "flex", gap: 4, marginBottom: 16, borderBottom: "1px solid #1e293b" }}>
        {["tools", "findings", "targets"].map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            style={{
              padding: "8px 18px",
              background: activeTab === tab ? "#3b82f6" : "transparent",
              color: activeTab === tab ? "#fff" : "#94a3b8",
              border: "none",
              borderRadius: "6px 6px 0 0",
              cursor: "pointer",
              fontWeight: activeTab === tab ? 600 : 400,
              textTransform: "capitalize",
            }}
          >
            {tab === "tools" && `Tools (${toolSummary.length})`}
            {tab === "findings" && `Findings (${findingsTotal})`}
            {tab === "targets" && `Targets (${targets.length})`}
          </button>
        ))}
      </div>

      {/* TOOLS tab — per-stage, per-tool breakdown */}
      {activeTab === "tools" && (
        <div>
          {STAGE_ORDER.map((stage) => {
            const tools = byStage[stage] || [];
            if (tools.length === 0) return null;
            return (
              <div key={stage} style={{ marginBottom: 24 }}>
                <h3 style={{ color: "#94a3b8", textTransform: "uppercase", fontSize: 12, letterSpacing: 1, marginBottom: 8 }}>
                  {stage}
                </h3>
                <div className="card" style={{ padding: 0 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>Tool</th>
                        <th>Status</th>
                        <th>Findings</th>
                        <th>Duration</th>
                        <th></th>
                      </tr>
                    </thead>
                    <tbody>
                      {tools.map((t) => (
                        <tr key={t.tool_name}>
                          <td style={{ fontWeight: 500 }}>{t.tool_name}</td>
                          <td>{statusBadge(t.status)}</td>
                          <td>
                            <strong style={{ color: t.findings_count > 0 ? "#22c55e" : "#64748b" }}>
                              {t.findings_count}
                            </strong>
                          </td>
                          <td style={{ fontSize: 13 }}>
                            {formatDuration(t.duration_s, t.status)}
                          </td>
                          <td>
                            {t.findings_count > 0 && (
                              <button
                                className="btn btn-secondary btn-sm"
                                onClick={() => { setToolFilter(t.tool_name); setActiveTab("findings"); }}
                              >
                                View →
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            );
          })}

          {/* Per-scan findings breakdown section */}
          <div style={{ marginTop: 8 }}>
            <h3 style={{ color: "#94a3b8", textTransform: "uppercase", fontSize: 12, letterSpacing: 1, marginBottom: 12 }}>
              Findings Breakdown
            </h3>
            {scan && scan.status !== "completed" ? (
              <div className="card" style={{ color: "#64748b", textAlign: "center", padding: "24px 16px" }}>
                Scan in progress — findings will appear when complete.
              </div>
            ) : (
              <div>
                {/* Severity summary pills */}
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 16 }}>
                  {SEVERITY_ORDER.map((sev) => {
                    const count = breakdownSeverityCounts[sev] || 0;
                    const colors = SEVERITY_COLORS[sev];
                    return (
                      <span
                        key={sev}
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 6,
                          background: colors.bg,
                          color: colors.text,
                          borderRadius: 999,
                          padding: "3px 12px",
                          fontSize: 13,
                          fontWeight: 600,
                        }}
                      >
                        {sev}
                        <span style={{
                          background: "rgba(0,0,0,0.18)",
                          borderRadius: 999,
                          padding: "1px 7px",
                          fontSize: 12,
                          fontWeight: 700,
                        }}>
                          {count}
                        </span>
                      </span>
                    );
                  })}
                </div>

                {/* Paginated findings list (25/page) */}
                {breakdownLoading ? (
                  <div className="loading">Loading findings...</div>
                ) : breakdownFindings.length === 0 ? (
                  <div className="card" style={{ color: "#64748b", textAlign: "center", padding: "16px" }}>
                    No findings for this scan.
                  </div>
                ) : (
                  <div className="card" style={{ padding: 0 }}>
                    <table>
                      <thead>
                        <tr>
                          <th>Severity</th>
                          <th>Title</th>
                          <th>Tool</th>
                          <th>Asset</th>
                        </tr>
                      </thead>
                      <tbody>
                        {breakdownFindings.map((f) => (
                          <tr key={f.id}>
                            <td>{severityBadge(f.severity)}</td>
                            <td style={{ maxWidth: 320, wordBreak: "break-word" }}>{f.title}</td>
                            <td style={{ fontSize: 12, color: "#94a3b8" }}>{f.tool_name}</td>
                            <td style={{ fontFamily: "monospace", fontSize: 12, color: "#94a3b8", maxWidth: 200, wordBreak: "break-all" }}>
                              {f.asset_value || (f.asset_id ? f.asset_id.slice(0, 8) + "…" : "—")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {breakdownTotal > BREAKDOWN_LIMIT && (
                      <div style={{ display: "flex", gap: 10, marginTop: 14, padding: "0 16px 14px" }}>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => {
                            const o = Math.max(0, breakdownOffset - BREAKDOWN_LIMIT);
                            setBreakdownOffset(o);
                            loadBreakdownFindings(o);
                          }}
                          disabled={breakdownOffset === 0}
                        >
                          Prev
                        </button>
                        <span style={{ color: "#64748b", fontSize: 13, alignSelf: "center" }}>
                          {breakdownOffset + 1}–{Math.min(breakdownOffset + BREAKDOWN_LIMIT, breakdownOffset + breakdownFindings.length)} of {breakdownTotal}
                        </span>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => {
                            const o = breakdownOffset + BREAKDOWN_LIMIT;
                            setBreakdownOffset(o);
                            loadBreakdownFindings(o);
                          }}
                          disabled={breakdownOffset + BREAKDOWN_LIMIT >= breakdownTotal}
                        >
                          Next
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* FINDINGS tab */}
      {activeTab === "findings" && (
        <div>
          <div className="form-row" style={{ marginBottom: 16 }}>
            <div>
              <label>Tool</label>
              <select value={toolFilter} onChange={(e) => setToolFilter(e.target.value)}>
                <option value="">All Tools</option>
                {toolNames.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
            <div>
              <label>Severity</label>
              <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                {["", "critical", "high", "medium", "low", "info"].map((s) => (
                  <option key={s} value={s}>{s || "All"}</option>
                ))}
              </select>
            </div>
            <div>
              <label>Domain</label>
              <input
                type="text"
                value={domainFilter}
                onChange={(e) => setDomainFilter(e.target.value)}
                placeholder="e.g. example.com"
                style={{ background: "#1a1d27", border: "1px solid #2d3148", borderRadius: 6, color: "#e2e8f0", padding: "6px 10px", fontSize: 14, width: 160 }}
              />
            </div>
            {(toolFilter || domainFilter) && (
              <button className="btn btn-secondary btn-sm" style={{ alignSelf: "flex-end" }}
                onClick={() => { setToolFilter(""); setDomainFilter(""); }}>
                Clear filters
              </button>
            )}
          </div>

          {findings.length === 0 ? (
            <div className="loading">No findings match the current filter.</div>
          ) : (
            <div className="card">
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Tool</th>
                    <th>Type</th>
                    <th>Title</th>
                    <th>Asset</th>
                    <th>Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td>{severityBadge(f.severity)}</td>
                      <td style={{ fontSize: 12 }}>{f.tool_name}</td>
                      <td style={{ fontSize: 12, color: "#64748b" }}>{f.finding_type}</td>
                      <td style={{ maxWidth: 340, wordBreak: "break-word" }}>{f.title}</td>
                      <td style={{ fontFamily: "monospace", fontSize: 12, color: "#94a3b8", maxWidth: 200, wordBreak: "break-all" }}>
                        {f.asset_value || f.asset_id?.slice(0, 8) + "…"}
                      </td>
                      <td style={{ whiteSpace: "nowrap", fontSize: 12 }}>
                        {f.first_seen ? new Date(f.first_seen).toLocaleDateString() : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {findingsTotal > FINDINGS_LIMIT && (
                <div style={{ display: "flex", gap: 10, marginTop: 14 }}>
                  <button className="btn btn-secondary btn-sm"
                    onClick={() => { const o = Math.max(0, findingsOffset - FINDINGS_LIMIT); setFindingsOffset(o); loadFindings(toolFilter, severityFilter, domainFilter, o); }}
                    disabled={findingsOffset === 0}>← Prev</button>
                  <span style={{ color: "#64748b", fontSize: 13, alignSelf: "center" }}>
                    {findingsOffset + 1}–{Math.min(findingsOffset + FINDINGS_LIMIT, findingsOffset + findings.length)} of {findingsTotal}
                  </span>
                  <button className="btn btn-secondary btn-sm"
                    onClick={() => { const o = findingsOffset + FINDINGS_LIMIT; setFindingsOffset(o); loadFindings(toolFilter, severityFilter, domainFilter, o); }}
                    disabled={findingsOffset + FINDINGS_LIMIT >= findingsTotal}>Next →</button>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* TARGETS tab */}
      {activeTab === "targets" && (
        <div>
          {seedTargets.length > 0 && (
            <div style={{ marginBottom: 20 }}>
              <h3 style={{ color: "#94a3b8", textTransform: "uppercase", fontSize: 12, letterSpacing: 1, marginBottom: 8 }}>
                Seed ({seedTargets.length})
              </h3>
              <div className="card">
                <table>
                  <thead><tr><th>Type</th><th>Value</th></tr></thead>
                  <tbody>
                    {seedTargets.map((t) => (
                      <tr key={t.id}>
                        <td><span className="badge badge-info">{t.type}</span></td>
                        <td style={{ fontFamily: "monospace", fontSize: 13 }}>{t.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
          {discoveredTargets.length > 0 && (
            <div>
              <h3 style={{ color: "#94a3b8", textTransform: "uppercase", fontSize: 12, letterSpacing: 1, marginBottom: 8 }}>
                Discovered ({discoveredTargets.length})
              </h3>
              <div className="card">
                <table>
                  <thead><tr><th>Type</th><th>Value</th></tr></thead>
                  <tbody>
                    {discoveredTargets.map((t) => (
                      <tr key={t.id}>
                        <td><span className="badge badge-info">{t.type}</span></td>
                        <td style={{ fontFamily: "monospace", fontSize: 13 }}>{t.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
          {targets.length === 0 && <div className="loading">No targets found.</div>}
        </div>
      )}
    </div>
  );
}
