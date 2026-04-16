import { useEffect, useState } from "react";
import { api } from "../api";

export default function Orgs({ orgId, onOrgChange, onOrgsChange }) {
  const [orgs, setOrgs] = useState([]);
  const [newName, setNewName] = useState("");
  const [err, setErr] = useState(null);
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState(null);

  async function loadOrgs() {
    try {
      const data = await api.listOrgs();
      const list = data.orgs || [];
      setOrgs(list);
      onOrgsChange(list);
    } catch (e) {
      setErr(e.message);
    }
  }

  useEffect(() => { loadOrgs(); }, []);

  async function createOrg(e) {
    e.preventDefault();
    if (!newName.trim()) return;
    setCreating(true);
    setErr(null);
    setCreated(null);
    try {
      const org = await api.createOrg(newName.trim());
      setCreated(org);
      setNewName("");
      await loadOrgs();
    } catch (e) {
      setErr(e.message);
    } finally {
      setCreating(false);
    }
  }

  return (
    <div>
      <h1>Organizations</h1>
      {err && <div className="error">{err}</div>}

      <div className="card" style={{ marginBottom: 20 }}>
        <h2>Create Organization</h2>
        <form onSubmit={createOrg}>
          <div className="form-row" style={{ alignItems: "flex-end" }}>
            <div>
              <label>Name</label>
              <input
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="e.g. my-bugbounty"
                style={{ background: "#1a1d27", border: "1px solid #2d3148", borderRadius: 6, color: "#e2e8f0", padding: "6px 10px", fontSize: 14, width: 220 }}
              />
            </div>
            <button className="btn btn-primary" type="submit" disabled={creating || !newName.trim()}>
              {creating ? "Creating..." : "Create"}
            </button>
          </div>
        </form>
        {created && (
          <div style={{ marginTop: 10, padding: "8px 12px", background: "#14532d", borderRadius: 6, color: "#4ade80", fontSize: 13 }}>
            Created: <strong>{created.name}</strong> — ID: <code style={{ fontSize: 11 }}>{created.id}</code>
            <button
              className="btn btn-secondary btn-sm"
              style={{ marginLeft: 12 }}
              onClick={() => onOrgChange(created.id)}
            >
              Switch to this org
            </button>
          </div>
        )}
      </div>

      <div className="card">
        <h2>All Organizations</h2>
        {orgs.length === 0 ? (
          <div className="loading">No organizations found.</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>ID</th>
                <th>Created</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {orgs.map((o) => (
                <tr key={o.id} style={{ background: o.id === orgId ? "rgba(59,130,246,0.08)" : undefined }}>
                  <td style={{ fontWeight: 500 }}>
                    {o.name}
                    {o.id === orgId && <span style={{ marginLeft: 8, fontSize: 11, color: "#3b82f6" }}>● active</span>}
                  </td>
                  <td style={{ fontFamily: "monospace", fontSize: 11, color: "#64748b" }}>{o.id}</td>
                  <td style={{ fontSize: 12, color: "#64748b" }}>{o.created_at ? new Date(o.created_at).toLocaleDateString() : "—"}</td>
                  <td>
                    {o.id !== orgId && (
                      <button className="btn btn-secondary btn-sm" onClick={() => onOrgChange(o.id)}>
                        Switch
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
