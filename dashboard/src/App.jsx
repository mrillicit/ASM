import { useState } from "react";
import Dashboard from "./pages/Dashboard";
import Scans from "./pages/Scans";
import ScanDetail from "./pages/ScanDetail";
import Findings from "./pages/Findings";
import Tools from "./pages/Tools";
import "./App.css";

const PAGES = ["Dashboard", "Scans", "Findings", "Tools"];

export default function App() {
  const [page, setPage] = useState("Dashboard");
  const [scanId, setScanId] = useState(null);

  function navigate(p, id = null) {
    setPage(p);
    setScanId(id);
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
      </nav>
      <main className="main">
        {page === "Dashboard" && <Dashboard onNavigate={navigate} />}
        {page === "Scans" && <Scans onSelect={(id) => navigate("ScanDetail", id)} />}
        {page === "ScanDetail" && scanId && (
          <ScanDetail id={scanId} onBack={() => navigate("Scans")} />
        )}
        {page === "Findings" && <Findings />}
        {page === "Tools" && <Tools />}
      </main>
    </div>
  );
}
