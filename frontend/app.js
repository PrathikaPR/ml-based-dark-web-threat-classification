const API = "http://127.0.0.1:8000";

function el(id){ return document.getElementById(id); }

el("btnAnalyze").addEventListener("click", async () => {
  const url = el("url").value.trim();
  if (!url) return alert("Paste a URL");

  const res = await fetch(`${API}/analyze`, {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({url})
  });

  if (!res.ok) {
    const err = await res.json().catch(()=>({detail:"Unknown error"}));
    return alert(err.detail || "Error");
  }

  const data = await res.json();
  render(data);
});

el("btnCSV").addEventListener("click", async () => {
  const url = el("url").value.trim();
  if (!url) return alert("Paste a URL");

  const res = await fetch(`${API}/analyze_csv`, {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({url})
  });

  if (!res.ok) {
    const err = await res.json().catch(()=>({detail:"Unknown error"}));
    return alert(err.detail || "Error");
  }

  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "threat_report.csv";
  a.click();
  URL.revokeObjectURL(a.href);
});

function render(data){
  const div = el("result");
  const rows = data.categories || [];
  const summary = data.summary || {};

  div.innerHTML = `
    <h3>Summary</h3>
    <p><b>Overall Score:</b> ${summary.overall_score} | <b>Overall Severity:</b> ${summary.overall_severity}</p>

    <h3>Category Report</h3>
    <table>
      <thead>
        <tr>
          <th>Category</th>
          <th>Score</th>
          <th>Severity</th>
          <th>Matched Threats</th>
        </tr>
      </thead>
      <tbody>
        ${rows.map(r => `
          <tr>
            <td>${escapeHtml(r.category)}</td>
            <td>${r.category_score}</td>
            <td>${escapeHtml(r.category_severity)}</td>
            <td>${escapeHtml(r.matched_threats || "")}</td>
          </tr>
        `).join("")}
      </tbody>
    </table>

    <h3>Raw JSON</h3>
    <pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>
  `;
}

function escapeHtml(str){
  return String(str).replace(/[&<>"']/g, s => ({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"
  }[s]));
}
