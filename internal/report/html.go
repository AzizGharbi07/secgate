package report

import (
	"bytes"
	"html/template"

	"github.com/AzizGharbi07/secgate/internal/model"
)

const htmlReportTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>secgate Report — {{.Report.Target}}</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --crit:#f85149; --high:#fb8500; --med:#d29922; --low:#58a6ff; --ok:#3fb950; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); padding:24px; }
  h1 { margin:0 0 6px; font-size:1.6rem; }
  .meta { color:var(--muted); font-size:0.9rem; margin-bottom:20px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
  .card .label { color:var(--muted); font-size:0.78rem; text-transform:uppercase; letter-spacing:0.04em; }
  .card .val { font-size:1.65rem; font-weight:700; margin-top:4px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:600; color:#fff; }
  .sev-CRITICAL { background:var(--crit); }
  .sev-HIGH { background:var(--high); }
  .sev-MEDIUM { background:var(--med); color:#111; }
  .sev-LOW { background:var(--low); color:#111; }
  .sev-INFO { background:#6e7681; }
  .gate-pass { color:var(--ok); }
  .gate-fail { color:var(--crit); }
  .controls { display:flex; gap:10px; margin-bottom:14px; flex-wrap:wrap; }
  input, select { background:var(--card); border:1px solid var(--border); color:var(--text); padding:8px 10px; border-radius:6px; font-size:0.9rem; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; }
  th, td { padding:10px 12px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; font-size:0.86rem; }
  th { color:var(--muted); font-size:0.78rem; text-transform:uppercase; background:#11161d; }
  code { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:0.82rem; color:#c9d1d9; }
  .rem { color:var(--muted); font-size:0.8rem; margin-top:4px; }
</style>
</head>
<body>
  <h1>secgate Security Report</h1>
  <div class="meta">
    Target: <code>{{.Report.Target}}</code> · Files scanned: {{.Report.FilesScanned}} · Duration: {{.Report.DurationMs}} ms · Version: {{.Report.Version}} ·
    Gate ({{.Report.FailOn}}): {{if .Report.GatePassed}}<strong class="gate-pass">PASSED</strong>{{else}}<strong class="gate-fail">BLOCKED</strong>{{end}}
  </div>
  <div class="grid">
    <div class="card"><div class="label">Total Findings</div><div class="val">{{.Report.Summary.Total}}</div></div>
    <div class="card"><div class="label">Critical</div><div class="val" style="color:var(--crit)">{{.Critical}}</div></div>
    <div class="card"><div class="label">High</div><div class="val" style="color:var(--high)">{{.High}}</div></div>
    <div class="card"><div class="label">Medium</div><div class="val" style="color:var(--med)">{{.Medium}}</div></div>
    <div class="card"><div class="label">Low</div><div class="val" style="color:var(--low)">{{.Low}}</div></div>
  </div>
  <div class="controls">
    <input id="q" placeholder="Filter path, rule, message..." oninput="filterRows()">
    <select id="sev" onchange="filterRows()">
      <option value="">All severities</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="HIGH">HIGH</option>
      <option value="MEDIUM">MEDIUM</option>
      <option value="LOW">LOW</option>
      <option value="INFO">INFO</option>
    </select>
    <select id="sc" onchange="filterRows()">
      <option value="">All scanners</option>
      <option value="secrets">secrets</option>
      <option value="container">container</option>
      <option value="openapi">openapi</option>
    </select>
  </div>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Scanner</th><th>Location</th><th>Details &amp; Remediation</th></tr></thead>
    <tbody id="rows">
      {{range .Report.Findings}}
      <tr data-sev="{{.Severity}}" data-sc="{{.Scanner}}">
        <td><span class="badge sev-{{.Severity}}">{{.Severity}}</span></td>
        <td><code>{{.RuleID}}</code>{{if .OWASP}}<div class="rem">{{.OWASP}}</div>{{else if .CWE}}<div class="rem">{{.CWE}}</div>{{end}}</td>
        <td>{{.Scanner}}</td>
        <td><code>{{.FilePath}}:{{.StartLine}}</code></td>
        <td><div><strong>{{.Title}}</strong> — {{.Message}}</div>{{if .Snippet}}<div><code>{{.Snippet}}</code></div>{{end}}<div class="rem">{{.Remediation}}</div></td>
      </tr>
      {{else}}
      <tr><td colspan="5" style="text-align:center;color:var(--ok);padding:28px;">No security findings detected.</td></tr>
      {{end}}
    </tbody>
  </table>
<script>
function filterRows(){
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sev').value;
  const sc = document.getElementById('sc').value;
  for (const tr of document.querySelectorAll('#rows tr[data-sev]')) {
    const okSev = !sev || tr.dataset.sev === sev;
    const okSc = !sc || tr.dataset.sc === sc;
    const okQ = !q || tr.innerText.toLowerCase().includes(q);
    tr.style.display = (okSev && okSc && okQ) ? '' : 'none';
  }
}
</script>
</body>
</html>
`

var parsedHTMLTpl = template.Must(template.New("secgate-html").Parse(htmlReportTemplate))

type htmlViewData struct {
	Report   *model.ScanReport
	Critical int
	High     int
	Medium   int
	Low      int
}

// RenderHTML produces a self-contained, XSS-escaped dark-mode HTML report.
func RenderHTML(r *model.ScanReport) ([]byte, error) {
	data := htmlViewData{
		Report:   r,
		Critical: r.Summary.BySeverity[model.SeverityCritical],
		High:     r.Summary.BySeverity[model.SeverityHigh],
		Medium:   r.Summary.BySeverity[model.SeverityMedium],
		Low:      r.Summary.BySeverity[model.SeverityLow],
	}
	var buf bytes.Buffer
	if err := parsedHTMLTpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteHTML writes the HTML report to path.
func WriteHTML(r *model.ScanReport, path string) error {
	data, err := RenderHTML(r)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}
