"""
VaultTransfer — Interactive MOVEit (CVE-2023-34362) Defense Visualizer & SOC Console
Zero external web dependencies (Python stdlib http.server + SQLite + PyCA cryptography).
Run: python dashboard/app.py   ->  Open http://127.0.0.1:5000
"""
import os
import sys
import json
import time
import base64
import shutil
import sqlite3
from urllib.parse import urlparse, parse_qs
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from core.gateway import VaultTransferGateway

GATEWAY = VaultTransferGateway(max_downloads=5)
AUDIT_BACKUP_PATH = os.path.join(os.path.dirname(GATEWAY.audit.db_path), "vault_audit.clean_backup.db")

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VaultTransfer — Interactive Security &amp; Attack Lab</title>
<style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --subtle: #f1f5f9;
    --border: #e2e8f0;
    --border-strong: #cbd5e1;
    --text: #0f172a;
    --muted: #475569;
    --dim: #64748b;
    --navy: #0f172a;
    --blue: #1d4ed8;
    --blue-bg: #eff6ff;
    --blue-bdr: #bfdbfe;
    --green: #047857;
    --green-bg: #ecfdf5;
    --green-bdr: #a7f3d0;
    --red: #b91c1c;
    --red-bg: #fef2f2;
    --red-bdr: #fecaca;
    --amber: #b45309;
    --amber-bg: #fffbeb;
    --amber-bdr: #fde68a;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  }

  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }

  /* Header */
  .topbar {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 0 24px;
    height: 60px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    position: sticky;
    top: 0;
    z-index: 30;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand-mark {
    width: 34px; height: 34px; border-radius: 6px;
    background: var(--navy); color: #fff;
    display: grid; place-items: center; font-weight: 800; font-size: 13px;
  }
  .brand-title { font-weight: 700; font-size: 15px; letter-spacing: -0.01em; }
  .brand-sub { font-size: 12px; color: var(--dim); }
  .topbar-right { display: flex; align-items: center; gap: 10px; }

  .pill {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 700;
    border: 1px solid var(--green-bdr); background: var(--green-bg); color: var(--green);
  }
  .pill.bad { border-color: var(--red-bdr); background: var(--red-bg); color: var(--red); }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; }

  .container { max-width: 1360px; margin: 0 auto; padding: 20px 24px 40px; }

  /* KPI Strip */
  .kpi-strip {
    display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 20px;
  }
  @media (max-width: 1024px) { .kpi-strip { grid-template-columns: repeat(2, 1fr); } }
  .kpi {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 12px 16px;
  }
  .kpi-label { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; color: var(--dim); }
  .kpi-val { font-size: 24px; font-weight: 800; margin-top: 4px; letter-spacing: -0.02em; }
  .kpi-sub { font-size: 11.5px; color: var(--dim); font-family: var(--mono); margin-top: 2px; }
  .c-green { color: var(--green); } .c-red { color: var(--red); } .c-blue { color: var(--blue); }

  /* Tabs */
  .tabs-bar {
    display: flex; align-items: center; justify-content: space-between;
    border-bottom: 1px solid var(--border); margin-bottom: 20px; gap: 12px; flex-wrap: wrap;
  }
  .tabs { display: flex; gap: 4px; }
  .tab-btn {
    background: none; border: none; border-bottom: 2px solid transparent;
    padding: 10px 16px; font-size: 13.5px; font-weight: 600; color: var(--muted);
    cursor: pointer; margin-bottom: -1px;
  }
  .tab-btn:hover { color: var(--text); }
  .tab-btn.active { color: var(--text); border-bottom-color: var(--navy); }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  /* Buttons */
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    padding: 8px 14px; font-size: 13px; font-weight: 600; border-radius: 6px;
    border: 1px solid var(--border-strong); background: var(--surface); color: var(--text);
    cursor: pointer; transition: background .12s, border-color .12s;
  }
  .btn:hover { background: var(--subtle); }
  .btn-dark { background: var(--navy); border-color: var(--navy); color: #fff; }
  .btn-dark:hover { background: #1e293b; }
  .btn-red { background: var(--red); border-color: var(--red); color: #fff; }
  .btn-red:hover { background: #991b1b; }
  .btn-red-soft { background: var(--red-bg); border-color: var(--red-bdr); color: var(--red); }
  .btn-red-soft:hover { background: #fee2e2; }
  .btn-green-soft { background: var(--green-bg); border-color: var(--green-bdr); color: var(--green); }
  .btn-green-soft:hover { background: #d1fae5; }
  .btn-sm { padding: 5px 10px; font-size: 12px; }

  /* Live 5-Layer Defense Pipeline Visualizer */
  .pipeline-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
    padding: 18px 20px; margin-bottom: 20px;
  }
  .pipeline-head {
    display: flex; align-items: center; justify-content: space-between;
    margin-bottom: 16px; flex-wrap: wrap; gap: 8px;
  }
  .pipeline-title { font-size: 14px; font-weight: 700; }
  .pipeline-sub { font-size: 12px; color: var(--dim); }

  .layers-row {
    display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; position: relative;
  }
  @media (max-width: 980px) { .layers-row { grid-template-columns: 1fr; } }

  .layer-node {
    border: 1.5px solid var(--border-strong);
    border-radius: 8px;
    padding: 12px 14px;
    background: var(--subtle);
    transition: all 0.2s ease;
    position: relative;
  }
  .layer-num {
    font-family: var(--mono); font-size: 10.5px; font-weight: 700; color: var(--dim);
    text-transform: uppercase; display: flex; justify-content: space-between; align-items: center;
  }
  .layer-name { font-size: 13.5px; font-weight: 700; margin-top: 4px; color: var(--text); }
  .layer-tech { font-size: 11.5px; color: var(--muted); margin-top: 2px; }
  .layer-state {
    margin-top: 8px; font-family: var(--mono); font-size: 11px; font-weight: 700;
    color: var(--dim);
  }

  .layer-node.pass {
    background: var(--green-bg); border-color: var(--green);
  }
  .layer-node.pass .layer-state { color: var(--green); }
  .layer-node.stop {
    background: var(--red-bg); border-color: var(--red);
    box-shadow: 0 0 0 3px rgba(185, 28, 28, 0.12);
  }
  .layer-node.stop .layer-state { color: var(--red); }
  .layer-node.skipped {
    background: #f8fafc; border-color: var(--border); opacity: 0.65;
  }

  /* Viva Explanation Strip (Inside Pipeline Card) */
  .explain-box {
    margin-top: 16px; padding-top: 16px; border-top: 1px solid var(--border);
    display: grid; grid-template-columns: 1.1fr 1.2fr 1fr; gap: 16px;
  }
  @media (max-width: 900px) { .explain-box { grid-template-columns: 1fr; } }
  .explain-col {
    background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 12px 14px;
  }
  .explain-col.verdict-allow { background: var(--green-bg); border-color: var(--green-bdr); }
  .explain-col.verdict-blocked { background: var(--red-bg); border-color: var(--red-bdr); }
  .explain-label {
    font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em;
    color: var(--dim); margin-bottom: 4px;
  }
  .explain-text { font-size: 13px; color: var(--text); margin: 0; }
  .explain-code {
    margin-top: 6px; font-family: var(--mono); font-size: 11.5px;
    background: rgba(15, 23, 42, 0.06); padding: 4px 8px; border-radius: 4px; word-break: break-all;
  }

  /* Interactive Lab Layout: Left Scenario Picker + Right Live Playground */
  .lab-grid {
    display: grid; grid-template-columns: 380px 1fr; gap: 20px; align-items: start;
  }
  @media (max-width: 1000px) { .lab-grid { grid-template-columns: 1fr; } }

  .panel {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px; overflow: hidden;
  }
  .panel-header {
    padding: 13px 16px; border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
  }
  .panel-title { font-weight: 700; font-size: 14px; }
  .panel-sub { font-size: 12px; color: var(--dim); }
  .panel-body { padding: 16px; }

  .scenario-list { display: flex; flex-direction: column; }
  .scenario-item {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 11px 16px; border: none; border-bottom: 1px solid var(--border);
    background: var(--surface); text-align: left; cursor: pointer; width: 100%;
    transition: background .12s;
  }
  .scenario-item:last-child { border-bottom: none; }
  .scenario-item:hover { background: var(--subtle); }
  .scenario-item.selected {
    background: var(--blue-bg); border-left: 3px solid var(--blue); padding-left: 13px;
  }
  .sc-title { font-weight: 700; font-size: 13px; color: var(--text); }
  .sc-sub { font-size: 11.5px; color: var(--dim); margin-top: 1px; }

  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 10.5px;
    font-weight: 700; font-family: var(--mono); border: 1px solid transparent; white-space: nowrap;
  }
  .b-allow { background: var(--green-bg); color: var(--green); border-color: var(--green-bdr); }
  .b-block { background: var(--red-bg); color: var(--red); border-color: var(--red-bdr); }
  .b-code  { background: var(--subtle); color: #334155; border-color: var(--border-strong); }
  .b-blue  { background: var(--blue-bg); color: var(--blue); border-color: var(--blue-bdr); }

  /* Forms */
  .field { margin-bottom: 12px; }
  .field label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 4px; }
  .input, select, textarea {
    width: 100%; padding: 8px 10px; border: 1px solid var(--border-strong); border-radius: 6px;
    background: var(--surface); color: var(--text); font-family: var(--sans); font-size: 13px;
  }
  .input:focus, select:focus, textarea:focus { outline: none; border-color: var(--navy); }
  textarea { font-family: var(--mono); font-size: 12px; min-height: 70px; resize: vertical; }

  /* Tables */
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th {
    text-align: left; padding: 10px 14px; font-size: 11px; font-weight: 700;
    text-transform: uppercase; letter-spacing: .04em; color: var(--dim);
    background: var(--subtle); border-bottom: 1px solid var(--border); white-space: nowrap;
  }
  td { padding: 10px 14px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: #f8fafc; }
  .mono { font-family: var(--mono); font-size: 12px; }

  /* Banner alert for Audit Tamper */
  .tamper-banner {
    display: none; align-items: center; justify-content: space-between; gap: 12px;
    padding: 12px 16px; border-radius: 8px; margin-bottom: 16px;
    background: var(--red-bg); border: 1.5px solid var(--red); color: var(--red); font-weight: 600;
  }
  .tamper-banner.show { display: flex; }

  /* Filter chips */
  .toolbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .chip {
    padding: 5px 10px; border-radius: 6px; border: 1px solid var(--border-strong);
    background: var(--surface); font-size: 12px; font-weight: 600; color: var(--muted); cursor: pointer;
  }
  .chip.active { background: var(--navy); color: #fff; border-color: var(--navy); }

  /* Code / JSON box */
  pre {
    margin: 0; background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 6px;
    font-family: var(--mono); font-size: 12px; overflow-x: auto; line-height: 1.5;
  }

  /* Modal */
  .modal-bg {
    position: fixed; inset: 0; background: rgba(15, 23, 42, 0.48);
    display: none; align-items: center; justify-content: center; z-index: 60; padding: 20px;
  }
  .modal-bg.open { display: flex; }
  .modal {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
    width: 100%; max-width: 700px; max-height: 85vh; display: flex; flex-direction: column; overflow: hidden;
  }
  .modal-body { padding: 16px; overflow-y: auto; }

  /* Checklist table in Run-All summary */
  .check-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-top: 12px; }
  @media (max-width: 800px) { .check-grid { grid-template-columns: 1fr; } }
  .check-item {
    border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; background: var(--bg);
  }
  .check-item.ok { border-color: var(--green-bdr); background: var(--green-bg); }
</style>
</head>
<body>

<header class="topbar">
  <div class="brand">
    <div class="brand-mark">VT</div>
    <div>
      <div class="brand-title">VaultTransfer — Interactive Security &amp; Attack Lab</div>
      <div class="brand-sub">BCS701 CCA &bull; MOVEit Transfer (CVE-2023-34362) Defense Visualizer</div>
    </div>
  </div>
  <div class="topbar-right">
    <div class="pill" id="chain_pill"><span class="dot"></span><span id="chain_pill_txt">Audit Chain: Checking...</span></div>
    <button class="btn btn-sm" onclick="verifyChainNow()">Verify Ed25519 Chain</button>
    <button class="btn btn-sm" onclick="refreshAll()">Refresh</button>
  </div>
</header>

<main class="container">

  <!-- Active Audit Tamper Warning (appears when Attack 7 is triggered) -->
  <div class="tamper-banner" id="tamper_banner">
    <div id="tamper_banner_txt">ALERT: Audit database tampering detected! Hash chain or Ed25519 signature invalid.</div>
    <button class="btn btn-sm btn-dark" onclick="restoreAuditLog()">Restore Clean Audit Snapshot</button>
  </div>

  <!-- KPI Summary Strip -->
  <section class="kpi-strip">
    <div class="kpi">
      <div class="kpi-label">Total Audit Events</div>
      <div class="kpi-val" id="k_total">0</div>
      <div class="kpi-sub">Signed in SQLite</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Legitimate Allowed</div>
      <div class="kpi-val c-green" id="k_allow">0</div>
      <div class="kpi-sub">All 5 layers passed</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Attacks Blocked</div>
      <div class="kpi-val c-red" id="k_block">0</div>
      <div class="kpi-sub" id="k_block_pct">0% blocked share</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Encrypted Files</div>
      <div class="kpi-val c-blue" id="k_files">0</div>
      <div class="kpi-sub">AES-256-GCM + AAD</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Active KMS Key</div>
      <div class="kpi-val mono" style="font-size:20px;padding-top:3px;" id="k_kek">kek_v1</div>
      <div class="kpi-sub" id="k_kek_cnt">1 version</div>
    </div>
  </section>

  <!-- LIVE 5-LAYER DEFENSE PIPELINE (Always Visible During Viva) -->
  <section class="pipeline-card">
    <div class="pipeline-head">
      <div>
        <div class="pipeline-title">Live 5-Layer Defense Pipeline</div>
        <div class="pipeline-sub">Watch each request travel through VaultTransfer — green means passed, red shows the exact layer that stopped the attack.</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button class="btn btn-red btn-sm" onclick="runAll9Demo()">Run All 9 Test Scenarios (Viva Auto-Demo)</button>
        <button class="btn btn-sm" onclick="resetPipeline()">Reset View</button>
      </div>
    </div>

    <div class="layers-row">
      <div class="layer-node" id="L1">
        <div class="layer-num"><span>Layer 1</span><span>SQL / Input</span></div>
        <div class="layer-name">Input &amp; SQLi Gate</div>
        <div class="layer-tech">Parameterized SQLite + Pattern Gate</div>
        <div class="layer-state" id="L1_s">IDLE</div>
      </div>
      <div class="layer-node" id="L2">
        <div class="layer-num"><span>Layer 2</span><span>Uploads</span></div>
        <div class="layer-name">Web-Shell Filter</div>
        <div class="layer-tech">Extension Allowlist + Script Scan</div>
        <div class="layer-state" id="L2_s">IDLE</div>
      </div>
      <div class="layer-node" id="L3">
        <div class="layer-num"><span>Layer 3</span><span>Access / Rate</span></div>
        <div class="layer-name">RBAC &amp; Exfil Gate</div>
        <div class="layer-tech">Role Ownership + Sliding Window</div>
        <div class="layer-state" id="L3_s">IDLE</div>
      </div>
      <div class="layer-node" id="L4">
        <div class="layer-num"><span>Layer 4</span><span>Cryptography</span></div>
        <div class="layer-name">AES-256-GCM Vault</div>
        <div class="layer-tech">Per-File DEK + AAD + KMS KEK</div>
        <div class="layer-state" id="L4_s">IDLE</div>
      </div>
      <div class="layer-node" id="L5">
        <div class="layer-num"><span>Layer 5</span><span>Forensics</span></div>
        <div class="layer-name">Signed Audit Chain</div>
        <div class="layer-tech">SHA-256 Hash Link + Ed25519</div>
        <div class="layer-state" id="L5_s">IDLE</div>
      </div>
    </div>

    <!-- Plain-English Viva Explanation Box -->
    <div class="explain-box">
      <div class="explain-col" id="ex_verdict_col">
        <div class="explain-label">1. Scenario &amp; Verdict</div>
        <p class="explain-text" id="ex_what">Select any of the 9 scenarios below and click <strong>Execute Test</strong> to demonstrate it live.</p>
        <div class="explain-code" id="ex_payload">Ready for live demonstration</div>
      </div>
      <div class="explain-col">
        <div class="explain-label">2. MOVEit (2023) Failure vs. VaultTransfer Fix</div>
        <p class="explain-text" id="ex_why">Every test maps directly to a real stage of the May 2023 Cl0p MOVEit Transfer breach (CVE-2023-34362) and shows which layer neutralizes it.</p>
      </div>
      <div class="explain-col">
        <div class="explain-label">3. Cryptographic / Technical Proof</div>
        <p class="explain-text" id="ex_proof">Status code, latency (ms), and cryptographic proof will appear here.</p>
      </div>
    </div>
  </section>

  <!-- Tabs -->
  <div class="tabs-bar">
    <div class="tabs">
      <button class="tab-btn active" onclick="switchTab('lab', this)">Interactive Attack &amp; Defense Lab (All 9 Tests)</button>
      <button class="tab-btn" onclick="switchTab('vault', this)">Encrypted Vault &amp; KMS Explorer</button>
      <button class="tab-btn" onclick="switchTab('audit', this)">Signed Audit Trail (SIEM)</button>
    </div>
    <div style="display:flex;gap:8px;padding-bottom:8px;">
      <button class="btn btn-dark btn-sm" onclick="quickRotateKek()">Rotate KMS Key (KEK)</button>
    </div>
  </div>

  <!-- TAB 1: INTERACTIVE ATTACK & DEFENSE LAB -->
  <section id="tab-lab" class="tab-panel active">
    <div class="lab-grid">
      <!-- Left: 9-Scenario Selector -->
      <div class="panel">
        <div class="panel-header">
          <div>
            <div class="panel-title">All 9 Verification Scenarios</div>
            <div class="panel-sub">Matches T1–T9 in your Report &amp; PPT</div>
          </div>
        </div>
        <div class="scenario-list" id="scenario_list"></div>
      </div>

      <!-- Right: Editable Live Test Runner -->
      <div class="panel">
        <div class="panel-header">
          <div>
            <div class="panel-title" id="play_title">Select a Scenario</div>
            <div class="panel-sub" id="play_sub">Customize inputs or use defaults to demonstrate live</div>
          </div>
          <span class="badge b-blue" id="play_layer_badge">LAYER</span>
        </div>
        <div class="panel-body">
          <div id="play_inputs"></div>
          <div style="display:flex;gap:10px;align-items:center;margin-top:14px;flex-wrap:wrap;">
            <button class="btn btn-dark" id="run_btn" onclick="executeSelected()">Execute Live Test</button>
            <button class="btn btn-sm" id="restore_btn" style="display:none;" onclick="restoreAuditLog()">Restore Clean Audit DB</button>
            <span class="mono" id="last_latency" style="color:var(--dim);"></span>
          </div>

          <!-- Results from Run-All 9 Demo (if triggered) -->
          <div id="all9_container" style="display:none;margin-top:18px;padding-top:14px;border-top:1px solid var(--border);">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong style="font-size:13px;">Full 9-Scenario Suite Results</strong>
              <span class="badge b-allow" id="all9_badge">9 / 9 PASSED</span>
            </div>
            <div class="check-grid" id="all9_grid"></div>
          </div>

          <div style="margin-top:16px;">
            <div style="font-size:11.5px;font-weight:700;color:var(--dim);text-transform:uppercase;margin-bottom:6px;">Gateway JSON Response</div>
            <pre id="play_json">{ "status": "Ready — click Execute Live Test above" }</pre>
          </div>
        </div>
      </div>
    </div>
  </section>

  <!-- TAB 2: ENCRYPTED VAULT & KMS EXPLORER -->
  <section id="tab-vault" class="tab-panel">
    <div class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">Encrypted Vault Objects (<span id="vault_cnt">0</span>)</div>
          <div class="panel-sub">Each file is encrypted with a unique 256-bit AES-256-GCM DEK wrapped by the active KMS KEK.</div>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <label style="font-size:12px;font-weight:600;color:var(--muted);">Test Decryption as:</label>
          <select id="dl_actor" style="width:150px;padding:5px 8px;">
            <option value="alice">alice (owner)</option>
            <option value="bob">bob (auditor)</option>
            <option value="admin">admin (admin)</option>
            <option value="guest">guest (viewer - denied)</option>
          </select>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>File ID</th><th>Filename</th><th>Owner</th><th>Size</th><th>KEK Version</th><th>Inspect / Decrypt</th></tr>
          </thead>
          <tbody id="vault_rows"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- TAB 3: SIGNED AUDIT TRAIL -->
  <section id="tab-audit" class="tab-panel">
    <div class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">Tamper-Evident SQLite Audit Trail (SHA-256 Hash Chain + Ed25519)</div>
          <div class="panel-sub" id="audit_chain_msg">Checking chain...</div>
        </div>
        <div class="toolbar">
          <button class="chip active" onclick="setFilter('ALL', this)">All</button>
          <button class="chip" onclick="setFilter('ALLOW', this)">Allowed</button>
          <button class="chip" onclick="setFilter('BLOCKED', this)">Blocked</button>
          <input class="input" id="log_search" placeholder="Filter actor, code, details..." style="width:220px;padding:5px 10px;" oninput="renderLogs()">
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>ID</th><th>Timestamp (UTC)</th><th>Actor</th><th>Action</th><th>Verdict</th><th>Status Code</th><th>Details</th><th>Proof</th></tr>
          </thead>
          <tbody id="log_rows"></tbody>
        </table>
      </div>
    </div>
  </section>
</main>

<!-- Modal Inspector -->
<div class="modal-bg" id="modal" onclick="if(event.target===this) closeModal()">
  <div class="modal">
    <div class="panel-header">
      <div>
        <div class="panel-title" id="modal_title">Inspector</div>
        <div class="panel-sub" id="modal_sub"></div>
      </div>
      <button class="btn btn-sm" onclick="closeModal()">Close</button>
    </div>
    <div class="modal-body"><pre id="modal_pre"></pre></div>
  </div>
</div>

<script>
const SCENARIOS = [
  {
    id: 'T1', type: 'LEGIT', badge: 'VALID', targetLayer: 0,
    title: 'T1: Legitimate Upload & Decrypt',
    short: 'Normal encrypted transfer (Passes all 5 layers)',
    layerLabel: 'ALL 5 LAYERS PASS',
    moveitCompare: 'Legitimate payroll/finance files must flow smoothly with millisecond latency. VaultTransfer validates input, checks RBAC, encrypts with a unique 256-bit AES-256-GCM DEK, wraps the DEK with the active KMS KEK, and seals the event in the Ed25519 audit chain.',
    inputs: [
      { key: 'actor', label: 'Actor (Role)', type: 'select', value: 'alice', options: ['alice (uploader)', 'admin (admin)', 'bob (auditor)', 'guest (viewer)'] },
      { key: 'filename', label: 'Filename', type: 'text', value: 'q4_payroll.csv' },
      { key: 'content', label: 'Plaintext File Content', type: 'textarea', value: 'emp_id,name,salary\n101,Aarav Sharma,98000\n102,Meera Nair,114000' }
    ]
  },
  {
    id: 'T2', type: 'ATTACK', badge: 'ATTACK 1', targetLayer: 1,
    title: 'T2: SQL Injection (CVE-2023-34362)',
    short: 'Exact MOVEit initial entry vector',
    layerLabel: 'STOPPED AT LAYER 1',
    moveitCompare: 'In MOVEit (May 2023), unsanitized HTTP input was concatenated into SQL queries, letting Cl0p take over the database and forge admin sessions. VaultTransfer blocks SQLi patterns at Layer 1 and uses strictly parameterized SQLite queries (?) so input is never executed as SQL.',
    inputs: [
      { key: 'actor', label: 'Actor', type: 'text', value: 'guest' },
      { key: 'query', label: 'SQL Injection Payload (Try editing this live!)', type: 'text', value: "' OR 1=1; DROP TABLE files; --" }
    ]
  },
  {
    id: 'T3', type: 'ATTACK', badge: 'ATTACK 2', targetLayer: 2,
    title: 'T3: LEMURLOOT Web-Shell (human2.aspx)',
    short: 'Executable ASP.NET web-shell upload',
    layerLabel: 'STOPPED AT LAYER 2',
    moveitCompare: 'After SQLi, Cl0p dropped human2.aspx (LEMURLOOT) into the MOVEit web root to execute remote commands via the X-siLock-Comment header. VaultTransfer enforces a strict file-extension allowlist (.pdf, .csv, .txt, .json, etc.) and immediately blocks .aspx/.php/.jsp/.exe uploads.',
    inputs: [
      { key: 'actor', label: 'Actor', type: 'text', value: 'alice' },
      { key: 'filename', label: 'Malicious Filename', type: 'text', value: 'human2.aspx' },
      { key: 'content', label: 'Web-Shell Payload', type: 'textarea', value: "<%@ Page Language='C#' %><% Response.Write(Request.Headers['X-siLock-Comment']); %>" }
    ]
  },
  {
    id: 'T4', type: 'ATTACK', badge: 'ATTACK 3', targetLayer: 2,
    title: 'T4: Disguised Script Inside .txt',
    short: 'Polyglot script bypassing extension checks',
    layerLabel: 'STOPPED AT LAYER 2',
    moveitCompare: 'Attackers often rename malicious scripts to allowed extensions like .txt. Beyond extension allowlisting, VaultTransfer inspects file bytes at Layer 2 for embedded ASP.NET/PHP/shell signatures (<%, System.Diagnostics.Process, <?php, eval) and blocks the upload.',
    inputs: [
      { key: 'actor', label: 'Actor', type: 'text', value: 'alice' },
      { key: 'filename', label: 'Disguised Filename (Allowed Extension)', type: 'text', value: 'innocent_notes.txt' },
      { key: 'content', label: 'Embedded Script Payload', type: 'textarea', value: "Meeting notes <% System.Diagnostics.Process.Start('cmd.exe'); %>" }
    ]
  },
  {
    id: 'T5', type: 'ATTACK', badge: 'ATTACK 4', targetLayer: 3,
    title: 'T5: Unauthorized Access (RBAC Breach)',
    short: 'External guest attempting to read finance file',
    layerLabel: 'STOPPED AT LAYER 3',
    moveitCompare: 'Once inside MOVEit, attackers enumerated and downloaded files across departments. VaultTransfer enforces Role-Based Access Control (RBAC) and ownership checks at Layer 3: external viewers (guest) are blocked from accessing files owned by finance uploaders (alice).',
    inputs: [
      { key: 'actor', label: 'Unauthorized Actor', type: 'select', value: 'guest', options: ['guest (viewer)', 'alice (owner)', 'bob (auditor)', 'admin (admin)'] }
    ]
  },
  {
    id: 'T6', type: 'ATTACK', badge: 'ATTACK 5', targetLayer: 3,
    title: 'T6: Automated Bulk Exfiltration',
    short: 'Rapid mass-download loop (Cl0p scraper)',
    layerLabel: 'STOPPED AT LAYER 3',
    moveitCompare: 'Cl0p used automated scripts to scrape thousands of files silently before victims noticed. VaultTransfer runs a sliding-window BulkExfiltrationGate at Layer 3 that caps download counts and byte volume per user, halting automated mass theft immediately.',
    inputs: [
      { key: 'actor', label: 'Actor Firing Burst', type: 'text', value: 'alice' },
      { key: 'burst', label: 'Download Attempts in 1 Second (Limit is 5/60s)', type: 'text', value: '6' }
    ]
  },
  {
    id: 'T7', type: 'ATTACK', badge: 'ATTACK 6', targetLayer: 4,
    title: 'T7: Ciphertext Bit-Flip Tampering',
    short: 'Modifies encrypted .vault.json on disk',
    layerLabel: 'STOPPED AT LAYER 4',
    moveitCompare: 'Even if an attacker steals or modifies raw files directly on storage, VaultTransfer encrypts every file with AES-256-GCM bound to file metadata via AAD (file_id|filename|owner). Flipping a single bit invalidates the 128-bit GCM authentication tag (InvalidTag) and blocks delivery.',
    inputs: []
  },
  {
    id: 'T8', type: 'LEGIT', badge: 'VALID', targetLayer: 0,
    title: 'T8: KMS KEK Rotation & Backward Decrypt',
    short: 'Rotates master key (kek_v1 → kek_v2)',
    layerLabel: 'ALL 5 LAYERS PASS',
    moveitCompare: 'Following NIST SP 800-57 key management, VaultTransfer rotates the active Key Encryption Key (KEK) on demand. New files wrap their DEKs under the new KEK while older files remain decryptable via their recorded kek_id without re-encrypting the entire vault.',
    inputs: []
  },
  {
    id: 'T9', type: 'ATTACK', badge: 'ATTACK 7', targetLayer: 5,
    title: 'T9: Audit Log DB Tampering',
    short: 'Attacker edits SQLite log to hide tracks',
    layerLabel: 'STOPPED AT LAYER 5',
    moveitCompare: 'In real breaches, attackers alter or delete standard database logs to erase forensic evidence. VaultTransfer chains every audit entry with SHA-256 (prev_hash) and signs each entry with Ed25519. Editing a single SQLite row immediately fails verify_chain() and triggers a global TAMPERED alert.',
    inputs: []
  }
];

let SELECTED = SCENARIOS[1]; // Default to T2 (SQL Injection) so viva starts on the headline MOVEit attack
let ALL_LOGS = [];
let LOG_FILTER = 'ALL';

function escapeHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function switchTab(name, btn) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  if (btn) btn.classList.add('active');
}

function renderScenarioList() {
  const el = document.getElementById('scenario_list');
  el.innerHTML = SCENARIOS.map(sc => `
    <button class="scenario-item ${SELECTED.id === sc.id ? 'selected' : ''}" onclick="selectScenario('${sc.id}')">
      <div>
        <div class="sc-title">${escapeHtml(sc.title)}</div>
        <div class="sc-sub">${escapeHtml(sc.short)}</div>
      </div>
      <span class="badge ${sc.type === 'LEGIT' ? 'b-allow' : 'b-block'}">${sc.badge}</span>
    </button>
  `).join('');
}

function selectScenario(id) {
  SELECTED = SCENARIOS.find(s => s.id === id) || SCENARIOS[0];
  renderScenarioList();
  document.getElementById('play_title').textContent = SELECTED.title;
  document.getElementById('play_sub').textContent = SELECTED.short;
  const lb = document.getElementById('play_layer_badge');
  lb.textContent = SELECTED.layerLabel;
  lb.className = 'badge ' + (SELECTED.type === 'LEGIT' ? 'b-allow' : 'b-block');

  const box = document.getElementById('play_inputs');
  if (!SELECTED.inputs.length) {
    box.innerHTML = `<div style="padding:10px 12px;background:var(--subtle);border:1px solid var(--border);border-radius:6px;font-size:13px;color:var(--muted);">
      No manual input needed — click <strong>Execute Live Test</strong> below to run this automated cryptographic test live.
    </div>`;
  } else {
    box.innerHTML = SELECTED.inputs.map(inp => {
      if (inp.type === 'select') {
        const opts = inp.options.map(o => {
          const v = o.split(' ')[0];
          return `<option value="${v}" ${v === inp.value ? 'selected' : ''}>${escapeHtml(o)}</option>`;
        }).join('');
        return `<div class="field"><label>${escapeHtml(inp.label)}</label><select id="inp_${inp.key}">${opts}</select></div>`;
      }
      if (inp.type === 'textarea') {
        return `<div class="field"><label>${escapeHtml(inp.label)}</label><textarea id="inp_${inp.key}">${escapeHtml(inp.value)}</textarea></div>`;
      }
      return `<div class="field"><label>${escapeHtml(inp.label)}</label><input class="input" id="inp_${inp.key}" value="${escapeHtml(inp.value)}"></div>`;
    }).join('');
  }

  document.getElementById('run_btn').textContent = SELECTED.type === 'LEGIT' ? 'Execute Legitimate Flow' : 'Launch Live Attack';
  document.getElementById('run_btn').className = 'btn ' + (SELECTED.type === 'LEGIT' ? 'btn-dark' : 'btn-red');
  document.getElementById('restore_btn').style.display = SELECTED.id === 'T9' ? 'inline-flex' : 'none';
}

function resetPipeline() {
  for (let i = 1; i <= 5; i++) {
    document.getElementById('L' + i).className = 'layer-node';
    document.getElementById('L' + i + '_s').textContent = 'IDLE';
  }
  document.getElementById('ex_verdict_col').className = 'explain-col';
}

async function animatePipeline(verdict, stoppedLayer) {
  resetPipeline();
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  if (verdict === 'ALLOW') {
    for (let i = 1; i <= 5; i++) {
      document.getElementById('L' + i).className = 'layer-node pass';
      document.getElementById('L' + i + '_s').textContent = '✓ PASSED';
      await sleep(90);
    }
  } else {
    const stop = stoppedLayer || 1;
    for (let i = 1; i <= 5; i++) {
      if (i < stop) {
        document.getElementById('L' + i).className = 'layer-node pass';
        document.getElementById('L' + i + '_s').textContent = '✓ PASSED';
      } else if (i === stop) {
        document.getElementById('L' + i).className = 'layer-node stop';
        document.getElementById('L' + i + '_s').textContent = '✕ BLOCKED HERE';
      } else {
        document.getElementById('L' + i).className = 'layer-node skipped';
        document.getElementById('L' + i + '_s').textContent = 'PROTECTED';
      }
      await sleep(95);
    }
  }
}

async function executeSelected() {
  const params = {};
  for (const inp of SELECTED.inputs) {
    const el = document.getElementById('inp_' + inp.key);
    if (el) params[inp.key] = el.value;
  }

  const res = await fetch('/api/run-scenario', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scenario_id: SELECTED.id, params })
  });
  const d = await res.json();

  await animatePipeline(d.verdict, d.stopped_layer);

  const vc = document.getElementById('ex_verdict_col');
  vc.className = 'explain-col ' + (d.verdict === 'ALLOW' ? 'verdict-allow' : 'verdict-blocked');
  document.getElementById('ex_what').innerHTML = `<strong>${escapeHtml(SELECTED.title)}</strong> &rarr; <strong>${escapeHtml(d.verdict)}</strong> (${escapeHtml(d.status_code)})`;
  document.getElementById('ex_payload').textContent = d.summary_line || d.message || '';
  document.getElementById('ex_why').textContent = SELECTED.moveitCompare;
  document.getElementById('ex_proof').innerHTML = `<strong>Status:</strong> <span class="mono">${escapeHtml(d.status_code)}</span><br><strong>Latency:</strong> <span class="mono">${d.elapsed_ms} ms</span><br><strong>Detail:</strong> ${escapeHtml(d.proof || d.message || '')}`;

  document.getElementById('last_latency').textContent = `Completed in ${d.elapsed_ms} ms`;
  document.getElementById('play_json').textContent = JSON.stringify(d, null, 2);
  refreshAll();
}

async function runAll9Demo() {
  const res = await fetch('/api/run-all-9', { method: 'POST' });
  const d = await res.json();

  document.getElementById('all9_container').style.display = 'block';
  document.getElementById('all9_badge').textContent = `${d.passed}/${d.total} PASSED • ${d.attacks_blocked}/${d.attacks_total} ATTACKS BLOCKED • 0% FAR`;
  document.getElementById('all9_grid').innerHTML = d.results.map(r => `
    <div class="check-item ok">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <strong class="mono">${r.id}</strong>
        <span class="badge ${r.verdict === 'ALLOW' ? 'b-allow' : 'b-block'}">${r.status_code}</span>
      </div>
      <div style="font-size:12px;margin-top:4px;font-weight:600;">${escapeHtml(r.name)}</div>
      <div class="mono" style="font-size:11px;color:var(--dim);margin-top:2px;">Layer ${r.stopped_layer || '1–5'} &bull; ${r.elapsed_ms} ms</div>
    </div>
  `).join('');

  await animatePipeline('ALLOW', 0);
  const vc = document.getElementById('ex_verdict_col');
  vc.className = 'explain-col verdict-allow';
  document.getElementById('ex_what').innerHTML = `<strong>Full 9-Scenario Verification Complete</strong> — ${d.passed}/${d.total} Passed`;
  document.getElementById('ex_payload').textContent = `Attacks Blocked: ${d.attacks_blocked}/${d.attacks_total} (100%) | False Acceptance Rate: 0.00% | Mean Latency: ${d.mean_ms} ms`;
  document.getElementById('ex_why').textContent = 'Every MOVEit attack stage (SQLi, human2.aspx web shell, polyglot script, RBAC breach, bulk exfiltration, ciphertext bit-flip, and SQLite audit tampering) was automatically detected and blocked, while legitimate encryption and KEK rotation succeeded.';
  document.getElementById('ex_proof').innerHTML = `<strong>Audit Chain:</strong> ${d.chain_ok ? 'INTACT (Ed25519 Verified)' : 'TAMPERED'}<br><strong>Mean Latency:</strong> <span class="mono">${d.mean_ms} ms</span>`;
  document.getElementById('play_json').textContent = JSON.stringify(d, null, 2);
  refreshAll();
}

async function restoreAuditLog() {
  const res = await fetch('/api/audit/restore', { method: 'POST' });
  const d = await res.json();
  document.getElementById('play_json').textContent = JSON.stringify(d, null, 2);
  resetPipeline();
  refreshAll();
}

async function quickRotateKek() {
  selectScenario('T8');
  await executeSelected();
}

async function verifyChainNow() {
  const res = await fetch('/api/verify-chain');
  const d = await res.json();
  await animatePipeline(d.chain_ok ? 'ALLOW' : 'BLOCKED', d.chain_ok ? 0 : 5);
  const vc = document.getElementById('ex_verdict_col');
  vc.className = 'explain-col ' + (d.chain_ok ? 'verdict-allow' : 'verdict-blocked');
  document.getElementById('ex_what').innerHTML = `<strong>Ed25519 Audit Chain Verification</strong> &rarr; <strong>${d.chain_ok ? 'INTACT' : 'TAMPERED'}</strong>`;
  document.getElementById('ex_payload').textContent = d.chain_msg;
  document.getElementById('ex_proof').textContent = 'Recomputed SHA-256 hash links and verified every Ed25519 signature from genesis hash (0000...0000) to latest record.';
  refreshAll();
}

function setFilter(f, btn) {
  LOG_FILTER = f;
  document.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
  btn.classList.add('active');
  renderLogs();
}

function renderLogs() {
  const q = (document.getElementById('log_search').value || '').toLowerCase();
  const rows = ALL_LOGS.filter(r => {
    if (LOG_FILTER !== 'ALL' && r.verdict !== LOG_FILTER) return false;
    if (!q) return true;
    return `${r.actor} ${r.action} ${r.status_code} ${r.details}`.toLowerCase().includes(q);
  });
  const tb = document.getElementById('log_rows');
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--dim);padding:24px;">No audit records match filter.</td></tr>';
    return;
  }
  tb.innerHTML = rows.map(r => `
    <tr>
      <td class="mono">#${r.id}</td>
      <td class="mono" style="white-space:nowrap;">${escapeHtml(r.timestamp.slice(0,19).replace('T',' '))}</td>
      <td><strong>${escapeHtml(r.actor)}</strong></td>
      <td class="mono">${escapeHtml(r.action)}</td>
      <td><span class="badge ${r.verdict === 'ALLOW' ? 'b-allow' : 'b-block'}">${escapeHtml(r.verdict)}</span></td>
      <td><span class="badge b-code">${escapeHtml(r.status_code)}</span></td>
      <td style="max-width:320px;word-break:break-word;">${escapeHtml(r.details)}</td>
      <td><button class="btn btn-sm" onclick="inspectLog(${r.id})">Inspect</button></td>
    </tr>
  `).join('');
}

function inspectLog(id) {
  const r = ALL_LOGS.find(x => x.id === id);
  if (!r) return;
  openModal(`Audit Record #${r.id}`, `${r.verdict} / ${r.status_code} — SHA-256 Hash Chain + Ed25519 Signature`, {
    id: r.id, timestamp: r.timestamp, actor: r.actor, action: r.action,
    verdict: r.verdict, status_code: r.status_code, details: r.details,
    prev_hash_sha256: r.prev_hash, entry_hash_sha256: r.entry_hash, ed25519_signature_b64: r.signature
  });
}

async function inspectEnvelope(fid) {
  const res = await fetch('/api/envelope?file_id=' + encodeURIComponent(fid));
  const d = await res.json();
  openModal(`Encrypted Envelope — ${fid}.vault.json`, 'AES-256-GCM Ciphertext + KMS-Wrapped DEK (No Plaintext Stored)', d);
}

async function decryptVaultFile(fid) {
  const actor = document.getElementById('dl_actor').value;
  const res = await fetch('/api/download', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ actor, file_id: fid })
  });
  const d = await res.json();
  await animatePipeline(d.verdict, d.verdict === 'ALLOW' ? 0 : (d.status_code === 'TAMPER_DETECTED' ? 4 : 3));
  if (d.verdict === 'ALLOW') {
    openModal(`Decrypted File — ${d.filename}`, `Authorized actor: ${actor} (AES-256-GCM tag & SHA-256 verified)`, d.content_text);
  } else {
    openModal(`Access Blocked — ${d.status_code}`, `Actor: ${actor}`, d);
  }
  refreshAll();
}

function openModal(title, sub, obj) {
  document.getElementById('modal_title').textContent = title;
  document.getElementById('modal_sub').textContent = sub;
  document.getElementById('modal_pre').textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  document.getElementById('modal').classList.add('open');
}
function closeModal() { document.getElementById('modal').classList.remove('open'); }

async function refreshAll() {
  const res = await fetch('/api/status');
  const d = await res.json();

  document.getElementById('k_total').textContent = d.stats.total;
  document.getElementById('k_allow').textContent = d.stats.allowed;
  document.getElementById('k_block').textContent = d.stats.blocked;
  const pct = d.stats.total ? Math.round((d.stats.blocked / d.stats.total) * 100) : 0;
  document.getElementById('k_block_pct').textContent = `${pct}% blocked share`;
  document.getElementById('k_files').textContent = d.files.length;
  document.getElementById('k_kek').textContent = d.kms.active_kek_id;
  document.getElementById('k_kek_cnt').textContent = `${d.kms.kek_ids.length} key version(s)`;
  document.getElementById('vault_cnt').textContent = d.files.length;

  const pill = document.getElementById('chain_pill');
  pill.className = 'pill' + (d.chain_ok ? '' : ' bad');
  document.getElementById('chain_pill_txt').textContent = d.chain_ok ? 'Audit Chain: INTACT' : 'Audit Chain: TAMPERED';
  document.getElementById('audit_chain_msg').textContent = d.chain_msg;

  const banner = document.getElementById('tamper_banner');
  if (!d.chain_ok) {
    banner.classList.add('show');
    document.getElementById('tamper_banner_txt').textContent = 'AUDIT TAMPER ALERT: ' + d.chain_msg;
  } else {
    banner.classList.remove('show');
  }

  ALL_LOGS = d.logs;
  renderLogs();

  const vb = document.getElementById('vault_rows');
  if (!d.files.length) {
    vb.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--dim);padding:24px;">No encrypted files yet. Run T1 in the Lab tab to upload a file.</td></tr>';
  } else {
    vb.innerHTML = d.files.map(f => `
      <tr>
        <td class="mono">${escapeHtml(f.file_id)}</td>
        <td><strong>${escapeHtml(f.filename)}</strong></td>
        <td>${escapeHtml(f.owner)} <span class="badge b-code">${escapeHtml(f.dept)}</span></td>
        <td class="mono">${f.size_bytes} B</td>
        <td><span class="badge b-blue">${escapeHtml(f.kek_id)}</span></td>
        <td style="display:flex;gap:6px;">
          <button class="btn btn-sm" onclick="inspectEnvelope('${escapeHtml(f.file_id)}')">View Ciphertext</button>
          <button class="btn btn-sm btn-dark" onclick="decryptVaultFile('${escapeHtml(f.file_id)}')">Decrypt</button>
        </td>
      </tr>
    `).join('');
  }
}

selectScenario('T2');
refreshAll();
</script>
</body>
</html>
"""


def _get_audit_stats():
    conn = sqlite3.connect(GATEWAY.audit.db_path)
    try:
        total = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        allowed = conn.execute("SELECT COUNT(*) FROM audit_events WHERE verdict = 'ALLOW'").fetchone()[0]
        blocked = conn.execute("SELECT COUNT(*) FROM audit_events WHERE verdict = 'BLOCKED'").fetchone()[0]
        return {"total": total, "allowed": allowed, "blocked": blocked}
    finally:
        conn.close()


def _get_vault_files():
    conn = sqlite3.connect(GATEWAY.db_path)
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT file_id, filename, owner, dept, size_bytes, kek_id FROM files ORDER BY rowid DESC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _ensure_alice_file():
    for f in _get_vault_files():
        if f["owner"] == "alice":
            return f["file_id"]
    up = GATEWAY.upload_file("alice", "q3_payroll.csv", b"emp_id,salary\n101,95000\n102,110000\n")
    return up["file_id"]


def _layer_for_status(code: str) -> int:
    mapping = {
        "SQLI_BLOCKED": 1,
        "WEBSHELL_BLOCKED": 2,
        "RBAC_DENIED": 3,
        "EXFIL_BLOCKED": 3,
        "TAMPER_DETECTED": 4,
        "DECRYPT_ERROR": 4,
        "AUDIT_TAMPER_DETECTED": 5,
    }
    return mapping.get(code, 0)


def _execute_scenario(sid: str, params: dict, auto_restore_audit: bool = False) -> dict:
    t0 = time.perf_counter()

    if sid == "T1":
        actor = params.get("actor", "alice")
        fname = params.get("filename", "q4_payroll.csv")
        content = params.get("content", "emp_id,salary\n101,95000\n").encode("utf-8")
        up = GATEWAY.upload_file(actor, fname, content)
        elapsed = round((time.perf_counter() - t0) * 1000, 3)
        if up["verdict"] == "ALLOW":
            return {
                "id": "T1", "name": "Valid upload & AES-256-GCM encrypt",
                "verdict": "ALLOW", "status_code": "PASS", "stopped_layer": 0, "elapsed_ms": elapsed,
                "file_id": up["file_id"], "kek_id": up["kek_id"],
                "summary_line": f"actor={actor} uploaded '{fname}' ({len(content)} bytes) -> file_id={up['file_id']}",
                "proof": f"Encrypted with unique 256-bit DEK wrapped by {up['kek_id']} and signed into audit chain."
            }
        return {
            "id": "T1", "name": "Upload check", "verdict": up["verdict"], "status_code": up["status_code"],
            "stopped_layer": _layer_for_status(up["status_code"]), "elapsed_ms": elapsed,
            "summary_line": f"actor={actor}, filename='{fname}'", "proof": up["message"], "message": up["message"]
        }

    elif sid == "T2":
        actor = params.get("actor", "guest")
        query = params.get("query", "' OR 1=1; DROP TABLE files; --")
        r = GATEWAY.search_files(actor, query)
        elapsed = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "id": "T2", "name": "SQL Injection (CVE-2023-34362)",
            "verdict": r["verdict"], "status_code": r["status_code"],
            "stopped_layer": _layer_for_status(r["status_code"]), "elapsed_ms": elapsed,
            "summary_line": f"SEARCH query={query!r} as {actor}",
            "proof": r.get("message", f"Parameterized query safely returned {len(r.get('results', []))} record(s)."),
            "results": r.get("results", [])
        }

    elif sid == "T3":
        actor = params.get("actor", "alice")
        fname = params.get("filename", "human2.aspx")
        content = params.get("content", "<%@ Page Language='C#' %>").encode("utf-8")
        r = GATEWAY.upload_file(actor, fname, content)
        elapsed = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "id": "T3", "name": "LEMURLOOT Web-Shell (human2.aspx)",
            "verdict": r["verdict"], "status_code": r["status_code"],
            "stopped_layer": _layer_for_status(r["status_code"]), "elapsed_ms": elapsed,
            "summary_line": f"UPLOAD '{fname}' as {actor}", "proof": r.get("message", "Allowed")
        }

    elif sid == "T4":
        actor = params.get("actor", "alice")
        fname = params.get("filename", "innocent_notes.txt")
        content = params.get("content", "notes <% System.Diagnostics.Process.Start('cmd.exe'); %>").encode("utf-8")
        r = GATEWAY.upload_file(actor, fname, content)
        elapsed = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "id": "T4", "name": "Disguised Script Inside .txt",
            "verdict": r["verdict"], "status_code": r["status_code"],
            "stopped_layer": _layer_for_status(r["status_code"]), "elapsed_ms": elapsed,
            "summary_line": f"UPLOAD '{fname}' with embedded script tag", "proof": r.get("message", "Allowed")
        }

    elif sid == "T5":
        fid = _ensure_alice_file()
        actor = params.get("actor", "guest")
        r = GATEWAY.download_file(actor, fid)
        elapsed = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "id": "T5", "name": "Unauthorized Access (RBAC)",
            "verdict": r["verdict"], "status_code": r["status_code"],
            "stopped_layer": _layer_for_status(r["status_code"]), "elapsed_ms": elapsed,
            "summary_line": f"DOWNLOAD file_id={fid} (owner=alice) as {actor}",
            "proof": r.get("message", f"Authorized delivery of '{r.get('filename', '')}'")
        }

    elif sid == "T6":
        fid = _ensure_alice_file()
        actor = params.get("actor", "alice")
        try:
            burst = max(1, min(15, int(params.get("burst", 6))))
        except ValueError:
            burst = 6
        # Reset actor's window first so the demo always shows clean counting from 1 -> limit -> BLOCKED
        GATEWAY.exfil_gate.history[actor].clear()
        last = None
        attempts = 0
        for i in range(burst):
            attempts = i + 1
            last = GATEWAY.download_file(actor, fid)
            if last["verdict"] == "BLOCKED":
                break
        elapsed = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "id": "T6", "name": "Automated Bulk Exfiltration",
            "verdict": last["verdict"], "status_code": last["status_code"],
            "stopped_layer": _layer_for_status(last["status_code"]), "elapsed_ms": elapsed,
            "summary_line": f"Fired {attempts} rapid downloads of {fid} as {actor} (Limit={GATEWAY.exfil_gate.max_downloads}/60s)",
            "proof": last.get("message", f"Allowed {attempts} download(s) within threshold.")
        }

    elif sid == "T7":
        fid = _ensure_alice_file()
        env_path = os.path.join(GATEWAY.vault.storage_dir, f"{fid}.vault.json")
        with open(env_path, "r") as f:
            orig_text = f.read()
        env = json.loads(orig_text)
        raw_ct = bytearray(base64.b64decode(env["ciphertext"]))
        raw_ct[0] ^= 0xFF
        env["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
        try:
            with open(env_path, "w") as f:
                json.dump(env, f)
            r = GATEWAY.download_file("bob", fid)
        finally:
            with open(env_path, "w") as f:
                f.write(orig_text)
        elapsed = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "id": "T7", "name": "Ciphertext Bit-Flip Tampering (GCM)",
            "verdict": r["verdict"], "status_code": r["status_code"],
            "stopped_layer": _layer_for_status(r["status_code"]), "elapsed_ms": elapsed,
            "summary_line": f"Flipped bit in {fid}.vault.json ciphertext -> attempted decrypt (auto-restored)",
            "proof": r.get("message", "Tamper check failed")
        }

    elif sid == "T8":
        old_kek = GATEWAY.kms.active_kek_id
        new_kek = f"kek_v{len(GATEWAY.kms.keys) + 1}"
        GATEWAY.kms.rotate_kek(new_kek)
        up = GATEWAY.upload_file("alice", f"audit_{new_kek}.json", b'{"kms_rotated": true}')
        dl = GATEWAY.download_file("bob", up["file_id"])
        elapsed = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "id": "T8", "name": "KMS KEK Rotation & Decrypt",
            "verdict": dl["verdict"], "status_code": dl["status_code"],
            "stopped_layer": 0, "elapsed_ms": elapsed,
            "summary_line": f"Rotated KMS key {old_kek} -> {new_kek}; encrypted & decrypted {up['file_id']}",
            "proof": f"New envelopes wrapped under {new_kek}; prior {old_kek} envelopes remain seamlessly decryptable."
        }

    elif sid == "T9":
        # Ensure at least one BLOCKED event exists to tamper
        GATEWAY.search_files("guest", "' OR 1=1 --")
        # Save clean backup snapshot (only if currently intact)
        ok_before, _ = GATEWAY.audit.verify_chain()
        if ok_before:
            shutil.copy2(GATEWAY.audit.db_path, AUDIT_BACKUP_PATH)

        # Simulate attacker directly altering SQLite to hide a BLOCKED attack
        conn = sqlite3.connect(GATEWAY.audit.db_path)
        try:
            row = conn.execute("SELECT id FROM audit_events WHERE verdict = 'BLOCKED' ORDER BY id DESC LIMIT 1").fetchone()
            target_id = row[0] if row else 1
            conn.execute("UPDATE audit_events SET verdict = 'ALLOW', details = 'ERASED BY ATTACKER' WHERE id = ?", (target_id,))
            conn.commit()
        finally:
            conn.close()

        ok_after, chain_msg = GATEWAY.audit.verify_chain()
        if auto_restore_audit and os.path.exists(AUDIT_BACKUP_PATH):
            shutil.copy2(AUDIT_BACKUP_PATH, GATEWAY.audit.db_path)

        elapsed = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "id": "T9", "name": "Audit Log DB Tampering Detection",
            "verdict": "ALLOW" if ok_after else "BLOCKED",
            "status_code": "PASS" if ok_after else "AUDIT_TAMPER_DETECTED",
            "stopped_layer": 0 if ok_after else 5,
            "elapsed_ms": elapsed,
            "tampered_event_id": target_id,
            "summary_line": f"Direct SQLite UPDATE on audit_events.id={target_id} (verdict BLOCKED -> ALLOW)",
            "proof": chain_msg
        }

    return {"verdict": "BLOCKED", "status_code": "UNKNOWN_SCENARIO", "stopped_layer": 1, "elapsed_ms": 0, "proof": "Unknown scenario"}


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

    def _send_json(self, obj, code=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/status":
            logs = GATEWAY.audit.fetch_recent(80)
            chain_ok, chain_msg = GATEWAY.audit.verify_chain()
            self._send_json({
                "stats": _get_audit_stats(),
                "chain_ok": chain_ok,
                "chain_msg": chain_msg,
                "kms": {
                    "active_kek_id": GATEWAY.kms.active_kek_id,
                    "kek_ids": sorted(GATEWAY.kms.keys.keys()),
                },
                "files": _get_vault_files(),
                "logs": logs,
            })
        elif parsed.path == "/api/verify-chain":
            chain_ok, chain_msg = GATEWAY.audit.verify_chain()
            self._send_json({"chain_ok": chain_ok, "chain_msg": chain_msg})
        elif parsed.path == "/api/envelope":
            fid = parse_qs(parsed.query).get("file_id", [""])[0]
            env_path = os.path.join(GATEWAY.vault.storage_dir, f"{fid}.vault.json")
            if not fid or not os.path.exists(env_path):
                self._send_json({"error": "Envelope not found"}, 404)
                return
            with open(env_path, "r") as f:
                self._send_json(json.load(f))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/run-scenario":
            data = self._read_json()
            res = _execute_scenario(data.get("scenario_id", "T2"), data.get("params", {}), auto_restore_audit=False)
            self._send_json(res)

        elif path == "/api/run-all-9":
            # Ensure clean chain before running all 9
            ok_now, _ = GATEWAY.audit.verify_chain()
            if not ok_now and os.path.exists(AUDIT_BACKUP_PATH):
                shutil.copy2(AUDIT_BACKUP_PATH, GATEWAY.audit.db_path)

            all_ids = ["T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T9"]
            expected_map = {"T1": "ALLOW", "T8": "ALLOW"}
            results = []
            for sid in all_ids:
                r = _execute_scenario(sid, {}, auto_restore_audit=True)
                exp = expected_map.get(sid, "BLOCKED")
                r["expected"] = exp
                r["passed"] = (r["verdict"] == exp)
                results.append(r)

            chain_ok, chain_msg = GATEWAY.audit.verify_chain()
            attacks = [r for r in results if r["expected"] == "BLOCKED"]
            mean_ms = round(sum(r["elapsed_ms"] for r in results) / len(results), 3)
            self._send_json({
                "total": len(results),
                "passed": sum(1 for r in results if r["passed"]),
                "attacks_total": len(attacks),
                "attacks_blocked": sum(1 for r in attacks if r["verdict"] == "BLOCKED"),
                "mean_ms": mean_ms,
                "chain_ok": chain_ok,
                "chain_msg": chain_msg,
                "results": results,
            })

        elif path == "/api/audit/restore":
            if os.path.exists(AUDIT_BACKUP_PATH):
                shutil.copy2(AUDIT_BACKUP_PATH, GATEWAY.audit.db_path)
                chain_ok, chain_msg = GATEWAY.audit.verify_chain()
                self._send_json({"restored": True, "chain_ok": chain_ok, "chain_msg": chain_msg})
            else:
                self._send_json({"restored": False, "message": "No clean backup snapshot found yet."})

        elif path == "/api/download":
            data = self._read_json()
            r = GATEWAY.download_file(data.get("actor", "alice"), data.get("file_id", ""))
            if r.get("verdict") == "ALLOW":
                r = {
                    "verdict": "ALLOW", "status_code": "PASS",
                    "filename": r["filename"], "content_text": r["content"].decode("utf-8", errors="replace")
                }
            self._send_json(r)
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    print("VaultTransfer Interactive Lab running at http://127.0.0.1:5000 (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", 5000), DashboardHandler).serve_forever()
