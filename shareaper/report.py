"""Render a :class:`~shareaper.models.ScanResult` into one self-contained,
offline HTML dashboard.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
from collections import Counter

from .models import ScanResult, SEVERITIES

_SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


def _ts(epoch: float) -> str:
    if not epoch:
        return "-"
    return _dt.datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")


def _flatten(scan: ScanResult) -> dict:
    hosts, shares, findings = [], [], []
    for h in scan.hosts:
        hosts.append({
            "host": h.host, "hostname": h.hostname, "os": h.os,
            "domain": h.domain, "auth": h.auth_used, "signing": h.smb_signing,
            "level": h.risk_level, "score": h.risk_score,
            "port_open": h.port_open, "error": h.error,
            "nshares": len([s for s in h.shares if s.type == "DISK"]),
        })
        for s in h.shares:
            access = _access_label(s)
            shares.append({
                "host": h.host, "name": s.name, "type": s.type,
                "remark": s.remark, "is_default": s.is_default,
                "readable": s.readable, "writable": s.writable,
                "access": access, "files": s.files_seen, "dirs": s.dirs_seen,
                "bytes": s.bytes_seen, "level": s.risk_level,
                "score": s.risk_score, "nfindings": len(s.findings),
                "error": s.error, "truncated": s.truncated,
            })
            for f in s.findings:
                findings.append({
                    "host": h.host, "share": s.name, "path": f.path,
                    "severity": f.severity, "category": f.category,
                    "rule": f.rule_name, "triage": f.triage,
                    "size": f.size, "reasons": f.reasons,
                })
    return {"hosts": hosts, "shares": shares, "findings": findings}


def _access_label(s) -> str:
    if s.type != "DISK":
        return s.type
    if s.writable:
        return "writable"
    if s.readable and not s.is_default:
        return "readable"
    if s.readable and s.is_default:
        return "readable-default"
    return "denied"


def _summarize(flat: dict) -> dict:
    hosts, shares, findings = flat["hosts"], flat["shares"], flat["findings"]
    disk = [s for s in shares if s["type"] == "DISK"]
    sev = Counter(f["severity"] for f in findings)
    cat = Counter(f["category"] for f in findings)
    acc = Counter(s["access"] for s in disk)
    return {
        "hosts_total": len(hosts),
        "hosts_ok": len([h for h in hosts if not h["error"]]),
        "hosts_risky": len([h for h in hosts if h["level"] in ("critical", "high")]),
        "shares_total": len(disk),
        "readable": len([s for s in disk if s["readable"]]),
        "readable_nondefault": len([s for s in disk
                                    if s["readable"] and not s["is_default"]]),
        "writable": len([s for s in disk if s["writable"]]),
        "findings_total": len(findings),
        "severity": {k: sev.get(k, 0) for k in SEVERITIES},
        "category": dict(cat.most_common()),
        "access": dict(acc),
    }


def build_dashboard(scan: ScanResult) -> str:
    flat = _flatten(scan)
    summary = _summarize(flat)
    meta = scan.meta.to_dict()

    payload = {"meta": meta, "summary": summary, **flat}
    data_json = json.dumps(payload, default=str)

    sev = summary["severity"]
    kpis = [
        ("Hosts scanned", summary["hosts_total"], "neutral"),
        ("Hosts w/ SMB", summary["hosts_ok"], "neutral"),
        ("Shares found", summary["shares_total"], "neutral"),
        ("Readable (non-default)", summary["readable_nondefault"], "warning"),
        ("Writable shares", summary["writable"], "critical"),
        ("Findings", summary["findings_total"], "neutral"),
        ("Critical findings", sev["critical"], "critical"),
        ("High findings", sev["high"], "serious"),
    ]
    kpi_html = "\n".join(
        f'<div class="kpi kpi--{tone}"><div class="kpi__v">{v}</div>'
        f'<div class="kpi__l">{html.escape(label)}</div></div>'
        for label, v, tone in kpis
    )

    return (_TEMPLATE
            .replace("__TOOL__", html.escape(meta.get("tool", "Shareaper")))
            .replace("__VERSION__", html.escape(str(meta.get("version", ""))))
            .replace("__MODE__", html.escape(meta.get("mode", "")))
            .replace("__AUTH__", html.escape(meta.get("auth_summary", "")))
            .replace("__TARGETS__", html.escape(meta.get("targets", "") or "-"))
            .replace("__STARTED__", _ts(meta.get("started", 0)))
            .replace("__FINISHED__", _ts(meta.get("finished", 0)))
            .replace("__GENERATED__", _ts(_dt.datetime.now().timestamp()))
            .replace("__KPIS__", kpi_html)
            .replace("__DATA__", data_json))


def write_report(scan: ScanResult, path: str) -> str:
    html_doc = build_dashboard(scan)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html_doc)
    return path


# --------------------------------------------------------------------------- #
# The template. CSS vars come straight from the dataviz reference palette.
# --------------------------------------------------------------------------- #
_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TOOL__ - SMB Share Report</title>
<style>
:root{
  color-scheme: light;
  --plane:#f9f9f9; --surface:#ffffff; --surface-2:#f3f4f6;
  --ink:#191919; --ink-2:#666666;
  --grid:#e7e7e7; --axis:#c2c2c2; --border:rgba(11,11,11,0.10);
  --blue:#257de0; --blue-100:#cce3fd; --blue-300:#6aabf1;
  --crit:#dc3c3d; --serious:#f18a59; --warning:#fbb315; --good:#0aac23;
  --muted:#9aa1ab;
}
:root[data-theme="dark"]{
  color-scheme: dark;
  --plane:#0b0b0b; --surface:#191919; --surface-2:#222326;
  --ink:#efefef; --ink-2:#9c9c9c;
  --grid:#303030; --axis:#474747; --border:rgba(255,255,255,0.10);
  --blue:#338ced; --blue-100:#13365e; --blue-300:#1b64be;
  --crit:#dc3c3d; --serious:#f18a59; --warning:#fbb315; --good:#0aac23;
  --muted:#5b616b;
}
*{box-sizing:border-box}
body{margin:0;background:var(--plane);color:var(--ink);
  font-family:system-ui,-apple-system,"Segoe UI",sans-serif;font-size:14px;line-height:1.45}
a{color:var(--blue)}
.wrap{max-width:1280px;margin:0 auto;padding:24px}
header.top{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:12px}
.brand .logo{width:38px;height:38px;border-radius:9px;background:var(--blue);
  display:grid;place-items:center;color:#fff;font-weight:700;font-size:20px}
.brand h1{font-size:20px;margin:0;font-weight:650}
.brand .sub{color:var(--ink-2);font-size:12.5px}
.meta{color:var(--ink-2);font-size:12.5px;text-align:right}
.meta b{color:var(--ink);font-weight:600}
.btn{border:1px solid var(--border);background:var(--surface);color:var(--ink);
  border-radius:8px;padding:6px 11px;font-size:13px;cursor:pointer}
.btn:hover{background:var(--surface-2)}
.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}

.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}
@media(max-width:860px){.kpis{grid-template-columns:repeat(2,1fr)}}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:12px;
  padding:14px 16px;box-shadow:0 1px 0 var(--border)}
.kpi__v{font-size:27px;font-weight:680;letter-spacing:-.5px}
.kpi__l{color:var(--ink-2);font-size:12px;margin-top:2px}
.kpi--critical .kpi__v{color:var(--crit)}
.kpi--serious .kpi__v{color:var(--serious)}
.kpi--warning .kpi__v{color:var(--warning)}

.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px}
@media(max-width:980px){.grid2{grid-template-columns:1fr}}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:16px}
.card h2{font-size:14px;margin:0 0 2px;font-weight:620}
.card .hint{color:var(--ink-2);font-size:12px;margin:0 0 14px}

.bars{display:flex;flex-direction:column;gap:9px}
.bar-row{display:grid;grid-template-columns:150px 1fr 46px;align-items:center;gap:10px}
.bar-row .lab{display:flex;align-items:center;gap:7px;color:var(--ink);font-size:12.5px}
.swatch{width:11px;height:11px;border-radius:3px;flex:none;border:1px solid var(--border)}
.track{background:var(--surface-2);border-radius:5px;height:14px;overflow:hidden}
.fill{height:100%;border-radius:5px;min-width:2px}
.bar-row .num{text-align:right;font-variant-numeric:tabular-nums;color:var(--ink-2);font-size:12.5px}

.sev-critical{background:var(--crit)} .sev-high{background:var(--serious)}
.sev-medium{background:var(--warning)} .sev-low{background:var(--muted)}
.sw-critical{background:var(--crit)} .sw-high{background:var(--serious)}
.sw-medium{background:var(--warning)} .sw-low{background:var(--muted)}
.sw-writable{background:var(--crit)} .sw-readable{background:var(--warning)}
.sw-readable-default{background:var(--blue)} .sw-denied{background:var(--muted)}
.ac-writable{background:var(--crit)} .ac-readable{background:var(--warning)}
.ac-readable-default{background:var(--blue)} .ac-denied{background:var(--muted)}

.heat-wrap{overflow:auto}
table.heat{border-collapse:separate;border-spacing:3px;font-size:12px}
table.heat th{color:var(--ink-2);font-weight:500;text-align:left;padding:3px 6px;position:sticky;left:0}
table.heat th.col{writing-mode:vertical-rl;transform:rotate(180deg);max-height:120px;font-weight:500}
.cell{width:26px;height:22px;border-radius:4px;border:1px solid var(--border);cursor:default}
.lvl-none{background:var(--surface-2)} .lvl-low{background:var(--blue-100)}
.lvl-medium{background:var(--warning)} .lvl-high{background:var(--serious)}
.lvl-critical{background:var(--crit)}

.legend{display:flex;gap:14px;flex-wrap:wrap;margin-top:12px;color:var(--ink-2);font-size:12px}
.legend span{display:inline-flex;align-items:center;gap:6px}

.filters{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:6px 0 12px}
.filters select,.filters input{background:var(--surface);color:var(--ink);
  border:1px solid var(--border);border-radius:8px;padding:6px 9px;font-size:13px}
.filters input{min-width:220px}
.count{color:var(--ink-2);font-size:12px;margin-left:auto}

table.data{width:100%;border-collapse:collapse;font-size:12.5px}
table.data th,table.data td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--grid);vertical-align:top}
table.data th{color:var(--ink-2);font-weight:600;cursor:pointer;user-select:none;white-space:nowrap}
table.data th:hover{color:var(--ink)}
table.data tbody tr:hover{background:var(--surface-2)}
.path{font-family:ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;word-break:break-all}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums}
.chip{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:600;color:#fff}
.chip.low{color:var(--ink)}
.pill{display:inline-block;padding:1px 7px;border-radius:6px;font-size:11px;
  border:1px solid var(--border);color:var(--ink-2)}
.yes{color:var(--crit);font-weight:600}.no{color:var(--ink-2)}
.footer{color:var(--ink-2);font-size:11.5px;text-align:center;margin:26px 0 8px}
.empty{color:var(--ink-2);padding:18px;text-align:center}
</style>
</head>
<body>
<div class="wrap">

<header class="top">
  <div class="brand">
    <div class="logo">S</div>
    <div>
      <h1>__TOOL__ <span style="font-weight:400;color:var(--ink-2);font-size:14px">v__VERSION__</span></h1>
      <div class="sub">SMB share hunt &middot; mode: <b>__MODE__</b> &middot; auth: __AUTH__</div>
    </div>
  </div>
  <div class="toolbar">
    <div class="meta">
      <div>targets: <b>__TARGETS__</b></div>
      <div>started __STARTED__ &middot; finished __FINISHED__</div>
    </div>
    <button class="btn" id="themeBtn">Light</button>
    <button class="btn" id="jsonBtn">Export JSON</button>
    <button class="btn" id="csvBtn">Export CSV</button>
  </div>
</header>

<div class="kpis">__KPIS__</div>

<div class="grid2">
  <div class="card">
    <h2>Findings by severity</h2>
    <p class="hint">Findings grouped by how serious they are.</p>
    <div class="bars" id="sevBars"></div>
  </div>
  <div class="card">
    <h2>Shares by access</h2>
    <p class="hint">Too much access is the signal worth looking at.</p>
    <div class="bars" id="accBars"></div>
  </div>
</div>

<div class="grid2">
  <div class="card">
    <h2>Top hosts by risk</h2>
    <p class="hint">Aggregated share risk per host.</p>
    <div class="bars" id="hostBars"></div>
  </div>
  <div class="card">
    <h2>Risk heatmap</h2>
    <p class="hint">Hosts &times; shares, coloured by share risk level.</p>
    <div class="heat-wrap" id="heat"></div>
    <div class="legend">
      <span><i class="swatch lvl-critical"></i>Critical</span>
      <span><i class="swatch lvl-high"></i>High</span>
      <span><i class="swatch lvl-medium"></i>Medium</span>
      <span><i class="swatch lvl-low"></i>Low</span>
      <span><i class="swatch lvl-none"></i>None</span>
    </div>
  </div>
</div>

<div class="card" style="margin-bottom:16px">
  <h2>Findings</h2>
  <div class="filters">
    <select id="fSev"><option value="">All severities</option>
      <option>critical</option><option>high</option><option>medium</option><option>low</option></select>
    <select id="fCat"><option value="">All categories</option></select>
    <select id="fTri"><option value="">Name &amp; content</option>
      <option value="name">Name match</option><option value="content">Content match</option></select>
    <input id="fSearch" placeholder="Search path / host / share / rule...">
    <span class="count" id="fCount"></span>
  </div>
  <table class="data" id="fTable">
    <thead><tr>
      <th data-k="severity">Severity</th><th data-k="host">Host</th>
      <th data-k="share">Share</th><th data-k="path">Path</th>
      <th data-k="rule">Rule</th><th data-k="category">Category</th>
      <th data-k="triage">Via</th><th data-k="size">Size</th>
    </tr></thead>
    <tbody></tbody>
  </table>
  <div class="empty" id="fEmpty" hidden>No findings match.</div>
</div>

<div class="card">
  <h2>Shares</h2>
  <div class="filters">
    <select id="sAcc"><option value="">All access</option>
      <option value="writable">writable</option><option value="readable">readable (non-default)</option>
      <option value="readable-default">readable (default)</option><option value="denied">denied</option></select>
    <select id="sLvl"><option value="">All risk</option>
      <option>critical</option><option>high</option><option>medium</option>
      <option>low</option><option>none</option></select>
    <input id="sSearch" placeholder="Search host / share / remark...">
    <span class="count" id="sCount"></span>
  </div>
  <table class="data" id="sTable">
    <thead><tr>
      <th data-k="level">Risk</th><th data-k="host">Host</th><th data-k="name">Share</th>
      <th data-k="access">Access</th><th data-k="nfindings">Findings</th>
      <th data-k="files">Files</th><th data-k="bytes">Size</th><th data-k="remark">Remark</th>
    </tr></thead>
    <tbody></tbody>
  </table>
  <div class="empty" id="sEmpty" hidden>No shares match.</div>
</div>

<div class="footer">Generated by __TOOL__ v__VERSION__ on __GENERATED__ &middot; offline report, no external resources.</div>
</div>

<script id="data" type="application/json">__DATA__</script>
<script>
const DATA = JSON.parse(document.getElementById('data').textContent);
const SEV = ['critical','high','medium','low'];
const SEVCOL = {critical:'var(--crit)',high:'var(--serious)',medium:'var(--warning)',low:'var(--muted)'};
const ACC = [['writable','writable'],['readable','readable (non-default)'],
             ['readable-default','readable (default)'],['denied','denied']];
const esc = s => (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmtBytes = n => { n=+n||0; const u=['B','KB','MB','GB','TB']; let i=0;
  while(n>=1024&&i<u.length-1){n/=1024;i++;} return (i?n.toFixed(1):n)+' '+u[i]; };

/* ---- theme ---- */
const themeBtn=document.getElementById('themeBtn');
function setTheme(t){document.documentElement.dataset.theme=t;themeBtn.textContent=t==='dark'?'Light':'Dark';}
themeBtn.onclick=()=>setTheme(document.documentElement.dataset.theme==='dark'?'light':'dark');

/* ---- bar charts ---- */
function bars(el, rows, cls){ // rows: [{label, value, swatchClass}]
  const max=Math.max(1,...rows.map(r=>r.value));
  el.innerHTML = rows.map(r=>`
    <div class="bar-row" title="${esc(r.label)}: ${r.value}">
      <div class="lab"><i class="swatch ${r.sw||''}"></i>${esc(r.label)}</div>
      <div class="track"><div class="fill ${r.fill||cls}" style="width:${r.value/max*100}%"></div></div>
      <div class="num">${r.value}</div>
    </div>`).join('') || '<div class="empty">No data.</div>';
}
bars(document.getElementById('sevBars'),
  SEV.map(s=>({label:s[0].toUpperCase()+s.slice(1),value:DATA.summary.severity[s]||0,
    sw:'sw-'+s,fill:'sev-'+s})));
bars(document.getElementById('accBars'),
  ACC.map(([k,lbl])=>({label:lbl,value:DATA.summary.access[k]||0,sw:'sw-'+k,fill:'ac-'+k})));

const topHosts=[...DATA.hosts].filter(h=>h.score>0).sort((a,b)=>b.score-a.score).slice(0,10);
bars(document.getElementById('hostBars'),
  topHosts.map(h=>({label:(h.hostname||h.host),value:h.score,sw:'sw-'+h.level,fill:'sev-'+h.level})));

/* ---- heatmap ---- */
(function(){
  const hosts=[...DATA.hosts].sort((a,b)=>b.score-a.score);
  const shareNames=[...new Set(DATA.shares.filter(s=>s.type==='DISK').map(s=>s.name))].sort();
  const idx={}; DATA.shares.forEach(s=>{idx[s.host+'\u0000'+s.name]=s;});
  if(!hosts.length||!shareNames.length){document.getElementById('heat').innerHTML='<div class="empty">No shares.</div>';return;}
  let h='<table class="heat"><thead><tr><th></th>'+
    shareNames.map(n=>`<th class="col">${esc(n)}</th>`).join('')+'</tr></thead><tbody>';
  hosts.forEach(ho=>{
    h+=`<tr><th>${esc(ho.hostname||ho.host)}</th>`;
    shareNames.forEach(n=>{
      const s=idx[ho.host+'\u0000'+n];
      const lvl=s?s.level:'none';
      const tip=s?`${ho.host} \\\\ ${n}\n${s.access}, ${s.nfindings} findings, risk ${s.score}`:'';
      h+=`<td><div class="cell lvl-${lvl}" title="${esc(tip)}"></div></td>`;
    });
    h+='</tr>';
  });
  document.getElementById('heat').innerHTML=h+'</tbody></table>';
})();

/* ---- generic sortable+filterable table ---- */
function makeTable(cfg){
  const tbody=document.querySelector(cfg.table+' tbody');
  const empty=document.getElementById(cfg.empty);
  let sortK=cfg.sortK, sortDir=-1;
  const rank={critical:4,high:3,medium:2,low:1,none:0};
  function val(row,k){ if(k==='severity'||k==='level')return rank[row[k]]??-1;
    return row[k]==null?'':row[k]; }
  function render(){
    let rows=DATA[cfg.src].slice();
    cfg.filters.forEach(f=>{const v=f.get();if(v!=='')rows=rows.filter(r=>f.test(r,v));});
    rows.sort((a,b)=>{const x=val(a,sortK),y=val(b,sortK);
      return (x<y?-1:x>y?1:0)*sortDir;});
    tbody.innerHTML=rows.map(cfg.row).join('');
    empty.hidden=rows.length>0;
    document.getElementById(cfg.count).textContent=rows.length+' / '+DATA[cfg.src].length;
  }
  document.querySelectorAll(cfg.table+' th').forEach(th=>th.onclick=()=>{
    const k=th.dataset.k; if(!k)return;
    if(k===sortK)sortDir*=-1; else {sortK=k;sortDir=-1;} render();});
  cfg.filters.forEach(f=>f.el.addEventListener('input',render));
  render();
}
const sevChip=s=>`<span class="chip ${s==='low'?'low':''}" style="background:${SEVCOL[s]}">${s}</span>`;
const lvlChip=l=> l==='none'
  ? `<span class="chip low" style="background:var(--surface-2)">none</span>`
  : sevChip(l);

makeTable({
  table:'#fTable', src:'findings', empty:'fEmpty', count:'fCount', sortK:'severity',
  filters:[
    {el:document.getElementById('fSev'),get(){return this.el.value;},test:(r,v)=>r.severity===v},
    {el:document.getElementById('fCat'),get(){return this.el.value;},test:(r,v)=>r.category===v},
    {el:document.getElementById('fTri'),get(){return this.el.value;},test:(r,v)=>r.triage===v},
    {el:document.getElementById('fSearch'),get(){return this.el.value.toLowerCase();},
     test:(r,v)=>(r.path+' '+r.host+' '+r.share+' '+r.rule+' '+(r.reasons||[]).join(' ')).toLowerCase().includes(v)},
  ],
  row:r=>`<tr>
    <td>${sevChip(r.severity)}</td><td class="mono">${esc(r.host)}</td>
    <td>${esc(r.share)}</td><td class="path" title="${esc((r.reasons||[]).join(' | '))}">${esc(r.path)}</td>
    <td>${esc(r.rule)}</td><td><span class="pill">${esc(r.category)}</span></td>
    <td>${esc(r.triage)}</td><td class="mono">${fmtBytes(r.size)}</td></tr>`,
});
// populate category filter
[...new Set(DATA.findings.map(f=>f.category))].sort().forEach(c=>{
  const o=document.createElement('option');o.textContent=c;document.getElementById('fCat').appendChild(o);});

makeTable({
  table:'#sTable', src:'shares', empty:'sEmpty', count:'sCount', sortK:'level',
  filters:[
    {el:document.getElementById('sAcc'),get(){return this.el.value;},test:(r,v)=>r.access===v},
    {el:document.getElementById('sLvl'),get(){return this.el.value;},test:(r,v)=>r.level===v},
    {el:document.getElementById('sSearch'),get(){return this.el.value.toLowerCase();},
     test:(r,v)=>((r.host+' '+r.name+' '+(r.remark||'')).toLowerCase().includes(v))},
  ],
  row:r=>`<tr>
    <td>${lvlChip(r.level)}</td>
    <td class="mono">${esc(r.host)}</td><td><b>${esc(r.name)}</b>${r.is_default?' <span class="pill">default</span>':''}</td>
    <td><span class="chip" style="background:${r.access==='writable'?'var(--crit)':r.access==='readable'?'var(--warning)':r.access==='readable-default'?'var(--blue)':'var(--muted)'}">${esc(r.access)}</span>
      ${r.writable?' <span class="yes">WRITE</span>':''}</td>
    <td class="mono">${r.nfindings}</td><td class="mono">${r.files}</td>
    <td class="mono">${fmtBytes(r.bytes)}</td><td>${esc(r.remark||'')}</td></tr>`,
});

/* ---- exports ---- */
function download(name,text,type){const b=new Blob([text],{type});
  const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=name;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);}
document.getElementById('jsonBtn').onclick=()=>download('shareaper.json',
  JSON.stringify(DATA,null,2),'application/json');
document.getElementById('csvBtn').onclick=()=>{
  const cols=['host','share','path','severity','category','rule','triage','size'];
  const q=v=>'"'+String(v==null?'':v).replace(/"/g,'""')+'"';
  const lines=[cols.join(',')].concat(DATA.findings.map(f=>cols.map(c=>q(f[c])).join(',')));
  download('shareaper-findings.csv',lines.join('\n'),'text/csv');};
</script>
</body>
</html>
"""
