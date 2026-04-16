import { useState, useEffect } from "react";
import Dashboard from "./pages/Dashboard";
import Scans from "./pages/Scans";
import ScanDetail from "./pages/ScanDetail";
import Findings from "./pages/Findings";
import Tools from "./pages/Tools";
import Orgs from "./pages/Orgs";
import { api } from "./api";
import "./App.css";

const PAGES = ["Dashboard", "Scans", "Findings", "Tools", "Orgs"];
const DEFAULT_ORG_ID = "00000000-0000-0000-0000-000000000001";

export default function App() {
  const [page, setPage] = useState("Dashboard");
  const [scanId, setScanId] = useState(null);
  const [orgs, setOrgs] = useState([]);
  const [orgId, setOrgId] = useState(() => localStorage.getItem("asm_org_id") || DEFAULT_ORG_ID);

  useEffect(() => {
    api.listOrgs().then((data) => setOrgs(data.orgs || [])).catch(() => {});
  }, []);

  function navigate(p, id = null) {
    setPage(p);
    setScanId(id);
  }

  function handleOrgChange(id) {
    setOrgId(id);
    localStorage.setItem("asm_org_id", id);
  }

  return (
    <div className="app">
      <nav className="nav">
        <span className="nav-brand">ASM Platform</span>
        {PAGES.map((p) => (
          <button
            key={p}
            className={"nav-btn" + (page === p || (p === "Scans" && page === "ScanDetail") ? " active" : "")}
            onClick={() => navigate(p)}
          >
            {p}
          </button>
        ))}
        <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ color: "#64748b", fontSize: 12 }}>Org:</span>
          <select
            value={orgId}
            onChange={(e) => handleOrgChange(e.target.value)}
            style={{ background: "#1e293b", border: "1px solid #2d3148", borderRadius: 6, color: "#e2e8f0", padding: "4px 8px", fontSize: 13 }}
          >
            {orgs.length === 0 && <option value={DEFAULT_ORG_ID}>default</option>}
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>{o.name}</option>
            ))}
          </select>
        </div>
      </nav>
      <main className="main">
        {page === "Dashboard" && <Dashboard onNavigate={navigate} orgId={orgId} />}
        {page === "Scans" && <Scans onSelect={(id) => navigate("ScanDetail", id)} orgId={orgId} />}
        {page === "ScanDetail" && scanId && (
          <ScanDetail id={scanId} onBack={() => navigate("Scans")} orgId={orgId} />
        )}
        {page === "Findings" && <Findings orgId={orgId} />}
        {page === "Tools" && <Tools />}
        {page === "Orgs" && <Orgs orgId={orgId} onOrgChange={handleOrgChange} onOrgsChange={setOrgs} />}
      </main>
    </div>
  );
}
