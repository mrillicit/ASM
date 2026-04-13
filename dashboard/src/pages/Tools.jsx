import { useEffect, useState } from "react";
import { api } from "../api";

export default function Tools() {
  const [tools, setTools] = useState([]);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(true);
  const [toggling, setToggling] = useState({});

  async function load() {
    setLoading(true);
    setErr(null);
    try {
      const data = await api.listTools();
      setTools(data.tools || []);
    } catch (e) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function toggle(name, currentlyEnabled) {
    setToggling((prev) => ({ ...prev, [name]: true }));
    try {
      await api.patchTool(name, !currentlyEnabled);
      setTools((prev) => prev.map((t) => t.name === name ? { ...t, enabled: !currentlyEnabled } : t));
    } catch (e) {
      setErr(e.message);
    } finally {
      setToggling((prev) => ({ ...prev, [name]: false }));
    }
  }

  return (
    <div>
      <h1>Tools</h1>
      {err && <div className="error">{err}</div>}
      {loading && <div className="loading">Loading...</div>}

      {!loading && tools.length === 0 && (
        <div className="loading">No tools registered. Run a scan to populate the tool registry.</div>
      )}

      {!loading && tools.length > 0 && (
        <div className="card">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Stage</th>
                <th>Version</th>
                <th>Enabled</th>
              </tr>
            </thead>
            <tbody>
              {tools.map((t) => (
                <tr key={t.name}>
                  <td>{t.name}</td>
                  <td>{t.stage}</td>
                  <td style={{ color: "#64748b", fontSize: 13 }}>{t.version || "—"}</td>
                  <td>
                    <button
                      className={`btn btn-sm ${t.enabled ? "btn-danger" : "btn-primary"}`}
                      onClick={() => toggle(t.name, t.enabled)}
                      disabled={toggling[t.name]}
                    >
                      {toggling[t.name] ? "..." : t.enabled ? "Disable" : "Enable"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
