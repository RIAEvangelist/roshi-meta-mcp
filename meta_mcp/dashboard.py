"""Roshi's Meta Studio — Multi-column local web dashboard & REST API (`https://roshi.meta.local/`).

Features:
  - Resizable & independently collapsible Left Platform Rail and Right Inspector/Composer Rail
    (`localStorage` persisted, double-click to reset) + Theater Mode (`T`) + Immersive Fullscreen (`F`).
  - Zen Mokugyo & Mallet animated loader (`/assets/mokugyo.png` + `/assets/mokugyo-mallet.png`).
  - Local-Only default + opt-in Intranet (LAN) Bearer-auth & offline QR pairing via `lan_share.py`.
  - PWA manifest (`/manifest.webmanifest`), passthrough `/sw.js`, and canonical HTTPS origin-guarded
    Local Desktop App install modal.
"""

from __future__ import annotations

import json
import mimetypes
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, PLATFORM_META, SERVICE_ID, SERVICE_NAME, SUPPORTED_PLATFORMS, __version__
from .config import get_default_config_dir
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .graph_api import MetaGraphClient, store_api_credentials
from .hosting import (
    DEFAULT_PORT,
    authorize_request,
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    is_loopback_request,
    load_hosting_config,
    rotate_token,
)
from .importers import import_meta_export
from .lan_share import bind_http_server_with_fallback, wrap_handler_with_lan_share
from .live_browser import MetaBrowserController, get_browser_diagnostics, set_preferred_browser
from .policy import MetaPolicy, PolicyLockedError, PolicyViolationError, load_policy, save_policy
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import MetaVault

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


def _render_dashboard_html() -> str:
    platforms_json = json.dumps(PLATFORM_META)
    return f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="theme-color" content="#08101c" />
<link rel="manifest" href="/manifest.webmanifest" />
<link rel="icon" type="image/png" href="/assets/logo.png" />
<title>Roshi's Meta Studio</title>
<style>
:root {{
  --bg: #08101c;
  --panel: #0e192c;
  --panel-2: #122138;
  --border: rgba(212, 168, 83, 0.22);
  --border-soft: rgba(148, 163, 184, 0.16);
  --gold: #d4a853;
  --gold-bright: #f5d27b;
  --cyan: #38bdf8;
  --green: #34d399;
  --rose: #fb7185;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --left-w: 260px;
  --right-w: 350px;
}}
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0; padding: 0; height: 100%; overflow: hidden;
  background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  font-size: 13.5px;
}}
a {{ color: var(--cyan); text-decoration: none; }}
.sr-only {{
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}}
.skip-link {{
  position: fixed; top: -120px; left: 14px; z-index: 9999;
  background: var(--gold-bright); color: #08101c; font-weight: 700;
  padding: 9px 14px; border-radius: 10px; text-decoration: none;
}}
.skip-link:focus {{ top: 10px; outline: 2px solid #fff; outline-offset: 2px; }}
:focus-visible {{ outline: 2px solid var(--gold-bright); outline-offset: 2px; }}
[dir="rtl"] .left-rail {{ border-right: none; border-left: 1px solid var(--border-soft); }}
[dir="rtl"] .right-rail {{ border-left: none; border-right: 1px solid var(--border-soft); }}
button, input, textarea, select {{
  font: inherit; color: var(--text); background: var(--panel-2);
  border: 1px solid var(--border-soft); border-radius: 8px;
}}
button {{
  cursor: pointer; padding: 6px 11px; transition: border-color .15s, background .15s, transform .08s;
}}
button:hover {{ border-color: var(--gold); background: #182b47; }}
button.primary {{
  background: linear-gradient(135deg, #c6953b, #e3bc6b); color: #08101c; font-weight: 600; border: none;
}}
button.primary:hover {{ filter: brightness(1.06); }}
button.cyan-btn {{
  background: rgba(56, 189, 248, 0.14); border-color: rgba(56, 189, 248, 0.45); color: #bae6fd;
}}
button.danger {{
  background: rgba(251, 113, 133, 0.14); border-color: rgba(251, 113, 133, 0.45); color: #fecdd3;
}}
input, textarea, select {{ padding: 7px 10px; width: 100%; }}
textarea {{ resize: vertical; min-height: 76px; }}

/* Top Bar */
.topbar {{
  height: 54px; display: flex; align-items: center; justify-content: space-between;
  padding: 0 14px; gap: 10px;
  background: linear-gradient(180deg, #0d182b, #091220);
  border-bottom: 1px solid var(--border);
}}
.brand {{ display: flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: .2px; }}
.brand img {{ width: 32px; height: 32px; object-fit: contain; }}
.brand .sub {{ font-size: 11px; color: var(--muted); font-weight: 500; }}
.top-controls {{ display: flex; align-items: center; gap: 7px; flex-wrap: nowrap; }}
.pill {{
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
  border-radius: 999px; font-size: 11.5px; font-weight: 600;
  border: 1px solid var(--border-soft); background: rgba(18, 33, 56, 0.9);
}}
.pill.local {{ border-color: rgba(52, 211, 153, 0.45); color: #6ee7b7; }}
.pill.lan {{ border-color: rgba(56, 189, 248, 0.55); color: #7dd3fc; }}
.pill.ro {{ border-color: rgba(251, 113, 133, 0.55); color: #fda4af; }}
.search-wrap {{ flex: 1; max-width: 380px; display: flex; gap: 6px; }}
.search-wrap input {{ height: 34px; }}

/* Studio 3-Column Shell */
.studio {{
  display: flex; height: calc(100vh - 54px); width: 100vw; overflow: hidden;
}}
body.theater .left-rail, body.theater .right-rail,
body.theater .splitter {{ display: none !important; }}
.left-rail {{
  width: var(--left-w); min-width: 190px; max-width: 420px;
  background: var(--panel); border-right: 1px solid var(--border-soft);
  display: flex; flex-direction: column; overflow-y: auto; padding: 12px; gap: 10px;
}}
.left-rail.collapsed, .right-rail.collapsed {{ display: none !important; }}
.right-rail {{
  width: var(--right-w); min-width: 240px; max-width: 560px;
  background: var(--panel); border-left: 1px solid var(--border-soft);
  display: flex; flex-direction: column; overflow-y: auto; padding: 12px; gap: 12px;
}}
.splitter {{
  width: 5px; cursor: col-resize; background: transparent; flex-shrink: 0;
  transition: background .15s;
}}
.splitter:hover, .splitter.active {{ background: rgba(212, 168, 83, 0.45); }}
.main-pane {{
  flex: 1; min-width: 0; display: flex; flex-direction: column; overflow: hidden;
}}
.tabs {{
  display: flex; gap: 4px; padding: 8px 14px 0; border-bottom: 1px solid var(--border-soft);
  background: #0a1424; overflow-x: auto; flex-shrink: 0;
}}
.tab {{
  padding: 8px 13px; border-radius: 8px 8px 0 0; border: 1px solid transparent;
  border-bottom: none; background: transparent; color: var(--muted); font-weight: 600; white-space: nowrap;
}}
.tab.active {{
  color: var(--gold-bright); background: var(--bg);
  border-color: var(--border);
}}
.content {{
  flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px;
}}

/* Cards & Lists */
.card {{
  background: var(--panel); border: 1px solid var(--border-soft); border-radius: 12px; padding: 14px;
}}
.card h3 {{ margin: 0 0 8px; font-size: 14px; color: var(--gold-bright); display: flex; align-items: center; justify-content: space-between; }}
.stats-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px;
}}
.stat {{
  background: var(--panel-2); border: 1px solid var(--border-soft); border-radius: 10px; padding: 11px;
}}
.stat .num {{ font-size: 22px; font-weight: 700; color: var(--cyan); }}
.stat .lbl {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; }}

.plat-btn {{
  display: flex; align-items: center; justify-content: space-between; width: 100%;
  padding: 8px 10px; border-radius: 9px; text-align: left; background: var(--panel-2);
  border: 1px solid var(--border-soft); margin-bottom: 5px;
}}
.plat-btn.active {{ border-color: var(--gold); background: rgba(212, 168, 83, 0.12); }}
.dot {{ width: 9px; height: 9px; border-radius: 50%; display: inline-block; margin-right: 7px; }}

.item-row {{
  padding: 10px 12px; border-radius: 9px; background: var(--panel-2);
  border: 1px solid var(--border-soft); margin-bottom: 8px;
}}
.item-row:hover {{ border-color: rgba(56, 189, 248, 0.45); }}
.meta-line {{ font-size: 11.5px; color: var(--muted); display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 4px; }}
.badge {{
  padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 600;
  background: rgba(56, 189, 248, 0.14); color: #7dd3fc;
}}
.badge.gold {{ background: rgba(212, 168, 83, 0.18); color: var(--gold-bright); }}
.badge.green {{ background: rgba(52, 211, 153, 0.16); color: #6ee7b7; }}

/* Browser Radio Cards */
.browser-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin-bottom: 10px; }}
.browser-card {{
  padding: 10px; border-radius: 10px; border: 1px solid var(--border-soft);
  background: var(--panel-2); cursor: pointer; display: flex; flex-direction: column; gap: 4px;
}}
.browser-card.selected {{ border-color: var(--gold); box-shadow: 0 0 0 1px var(--gold); background: rgba(212,168,83,.1); }}

/* Zen Mokugyo Loader */
.mokugyo-overlay {{
  position: fixed; inset: 0; background: rgba(8, 16, 28, 0.72); backdrop-filter: blur(4px);
  display: none; align-items: center; justify-content: center; z-index: 9999;
}}
.mokugyo-overlay.show {{ display: flex; }}
.mokugyo-card {{
  background: var(--panel); border: 1px solid var(--gold); border-radius: 16px;
  padding: 22px 28px; text-align: center; box-shadow: 0 18px 48px rgba(0,0,0,.55);
}}
.mokugyo-stage {{ position: relative; width: 116px; height: 96px; margin: 0 auto 10px; }}
.mokugyo-body {{
  position: absolute; bottom: 4px; left: 16px; width: 82px; height: 64px; object-fit: contain;
  animation: mokPulse 1.05s ease-in-out infinite;
}}
.mokugyo-mallet {{
  position: absolute; top: 0; right: 2px; width: 68px; height: 52px; object-fit: contain;
  transform-origin: 85% 78%; animation: malletTap 1.05s ease-in-out infinite;
}}
.mokugyo-ripple {{
  position: absolute; top: 28px; left: 40px; width: 34px; height: 34px; border-radius: 50%;
  border: 2px solid var(--gold); opacity: 0; animation: rippleOut 1.05s ease-out infinite;
}}
@keyframes malletTap {{
  0%, 100% {{ transform: rotate(16deg); }}
  40% {{ transform: rotate(-18deg); }}
  52% {{ transform: rotate(10deg); }}
}}
@keyframes mokPulse {{
  0%, 38%, 100% {{ transform: scale(1); }}
  44% {{ transform: scale(1.04, 0.96); }}
}}
@keyframes rippleOut {{
  0%, 38% {{ transform: scale(0.5); opacity: 0; }}
  44% {{ transform: scale(0.8); opacity: 0.85; border-color: var(--gold); }}
  95% {{ transform: scale(2.1); opacity: 0; border-color: var(--cyan); }}
}}

/* Modals */
.modal-bg {{
  position: fixed; inset: 0; background: rgba(4, 10, 20, 0.78);
  display: none; align-items: center; justify-content: center; z-index: 9000;
}}
.modal-bg.show {{ display: flex; }}
.modal {{
  width: min(520px, 92vw); background: var(--panel); border: 1px solid var(--gold);
  border-radius: 14px; padding: 18px 20px;
}}
.fullscreen-exit {{
  display: none; position: fixed; top: 10px; right: 14px; z-index: 9500;
}}
:fullscreen .fullscreen-exit {{ display: inline-flex; }}
.form-row {{ margin-bottom: 10px; }}
.form-row label {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }}
.toast {{
  position: fixed; bottom: 16px; right: 16px; background: #10243d;
  border: 1px solid var(--gold); color: var(--text); padding: 10px 14px;
  border-radius: 10px; z-index: 9900; display: none; max-width: 420px;
}}
@media (max-width: 960px) {{
  html, body {{ height: auto; min-height: 100%; overflow: auto; overflow-x: hidden; }}
  .topbar {{ height: auto; min-height: 54px; padding: 8px 12px; flex-wrap: wrap; }}
  .search-wrap {{ order: 3; flex: 1 1 100%; max-width: none; min-width: 0; }}
  .top-controls {{ flex-wrap: wrap; }}
  .studio {{ flex-direction: column; height: auto; width: 100%; overflow: visible; }}
  .splitter {{ display: none; }}
  .left-rail, .right-rail {{ width: 100%; min-width: 0; max-width: none; border-left: none; border-right: none; border-bottom: 1px solid var(--border-soft); }}
  .main-pane {{ width: 100%; min-width: 0; overflow: visible; }}
  .content {{ overflow: visible; padding: 12px; }}
}}
@media (prefers-reduced-motion: reduce) {{
  *, *::before, *::after {{
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
  }}
}}
</style>
</head>
<body>
<a class="skip-link" href="#mainStage" data-i18n="skip_main">Skip to live Meta Studio workspace</a>
<button type="button" class="fullscreen-exit primary" onclick="toggleFullscreen()">Exit Fullscreen (Esc)</button>

<header class="topbar" role="banner">
  <div class="brand">
    <img src="/assets/logo.png" alt="Roshi Meta" />
    <div>
      <div data-i18n="studio_title">Roshi's Meta Studio</div>
      <div class="sub">Facebook · Messenger · Instagram · Threads · WhatsApp · Business Suite</div>
    </div>
  </div>
  <div class="search-wrap" role="search" aria-label="Search Meta vault">
    <label class="sr-only" for="globalSearch">Search Meta vault</label>
    <input id="globalSearch" placeholder="FTS5 search across all Meta vaults..." onkeydown="if(event.key==='Enter') runSearch()" />
    <button type="button" class="cyan-btn" onclick="runSearch()">Search</button>
  </div>
  <div class="top-controls">
    <label class="sr-only" for="studioLangSelect">Language</label>
    <select id="studioLangSelect" aria-label="Select Studio language" style="width:auto;min-height:32px;padding:4px 8px;font-size:12px">
      <option value="en">EN</option><option value="es">ES</option><option value="fr">FR</option>
      <option value="de">DE</option><option value="ja">JA</option><option value="ko">KO</option>
      <option value="zh">ZH</option><option value="ar">AR</option><option value="pt">PT</option><option value="hi">HI</option>
    </select>
    <span id="hostingBadge" class="pill local">LOCAL ONLY</span>
    <button type="button" id="installAppBtn" class="cyan-btn" style="display:none" onclick="openInstallModal()">Install App</button>
    <button type="button" id="toggleLeftBtn" title="Toggle Left Rail" aria-controls="leftRail" aria-expanded="true" aria-label="Toggle Left Rail" onclick="toggleRail('left')">◧</button>
    <button type="button" id="toggleRightBtn" title="Toggle Right Inspector" aria-controls="rightRail" aria-expanded="true" aria-label="Toggle Right Inspector" onclick="toggleRail('right')">◨</button>
    <button type="button" id="toggleTheaterBtn" title="Theater Mode (T)" aria-pressed="false" onclick="toggleTheater()">Theater</button>
    <button type="button" title="Fullscreen (F)" aria-label="Toggle Fullscreen" onclick="toggleFullscreen()">⛶</button>
  </div>
</header>

<div id="studioLiveStatus" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div>
<div class="studio">
  <aside id="leftRail" class="left-rail" aria-label="Meta platforms and quick sync">
    <div style="font-size:11.5px;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.6px">Meta Platforms</div>
    <div id="platformList"></div>
    <div class="card" style="padding:10px">
      <div style="font-size:12px;font-weight:700;color:var(--gold-bright);margin-bottom:6px">Connected Accounts</div>
      <div id="accountMiniList" style="font-size:12px;color:var(--muted)">Loading…</div>
    </div>
    <div class="card" style="padding:10px">
      <div style="font-size:12px;font-weight:700;color:var(--cyan);margin-bottom:6px">Quick Sync</div>
      <button type="button" class="primary" style="width:100%;margin-bottom:6px" onclick="syncCurrentPlatform()">Sync Active Platform</button>
      <button type="button" style="width:100%" onclick="exportBundle()">Export SHA-256 Archive</button>
    </div>
  </aside>

  <div id="leftSplitter" class="splitter" aria-hidden="true" title="Drag to resize · Double-click to reset"></div>

  <main id="mainStage" class="main-pane" tabindex="-1">
    <nav id="studioTabs" class="tabs" role="tablist" aria-label="Meta Studio sections">
      <button id="tab-btn-overview" type="button" role="tab" aria-selected="true" aria-controls="tabContent" tabindex="0" class="tab active" data-tab="overview" onclick="switchTab('overview', this)">Overview</button>
      <button id="tab-btn-inbox" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="inbox" onclick="switchTab('inbox', this)">Unified Inbox</button>
      <button id="tab-btn-posts" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="posts" onclick="switchTab('posts', this)">Posts &amp; Feed</button>
      <button id="tab-btn-insights" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="insights" onclick="switchTab('insights', this)">Business &amp; Insights</button>
      <button id="tab-btn-drafts" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="drafts" onclick="switchTab('drafts', this)">Drafts &amp; Composer</button>
      <button id="tab-btn-connect" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="connect" onclick="switchTab('connect', this)">Connect &amp; Import</button>
      <button id="tab-btn-privacy" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="privacy" onclick="switchTab('privacy', this)">Privacy &amp; Watch</button>
      <button id="tab-btn-hosting" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="hosting" onclick="switchTab('hosting', this)">Hosting &amp; LAN QR</button>
    </nav>
    <section id="tabContent" class="content" role="tabpanel" aria-labelledby="tab-btn-overview"></section>
  </main>

  <div id="rightSplitter" class="splitter" aria-hidden="true" title="Drag to resize · Double-click to reset"></div>

  <aside id="rightRail" class="right-rail" aria-label="Dry-Run Safe Composer and ecosystem health">
    <div class="card">
      <h3>Dry-Run Safe Composer</h3>
      <div class="form-row">
        <label for="compPlatform">Platform</label>
        <select id="compPlatform">
          <option value="facebook">Facebook</option>
          <option value="instagram">Instagram</option>
          <option value="threads">Threads</option>
          <option value="messenger">Messenger DM</option>
          <option value="whatsapp">WhatsApp</option>
          <option value="business_suite">Meta Business Suite</option>
        </select>
      </div>
      <div class="form-row">
        <label for="compTarget">Account ID or Recipient</label>
        <input id="compTarget" placeholder="e.g. facebook:default or @handle / recipient" />
      </div>
      <div class="form-row">
        <label for="compBody">Post Caption / Message Text</label>
        <textarea id="compBody" placeholder="Draft your post, thread, or message..."></textarea>
      </div>
      <div style="display:flex;gap:6px">
        <button type="button" class="primary" style="flex:1" onclick="stageDraftPreview()">Stage Dry-Run Preview</button>
      </div>
      <div style="font-size:11px;color:var(--muted);margin-top:6px">
        All publishing &amp; messaging actions default strictly to <strong>dry-run preview</strong> before live send.
      </div>
    </div>

    <div class="card">
      <h3>Ecosystem Health</h3>
      <div id="ecoBox" style="font-size:12px;color:var(--muted);line-height:1.6">Checking Roshi ecosystem…</div>
    </div>

    <div class="card">
      <h3>Recent Audit Trail</h3>
      <div id="auditMini" style="font-size:11.5px;color:var(--muted)">No events yet.</div>
    </div>
  </aside>
</div>

<div id="mokugyoLoader" class="mokugyo-overlay" role="status" aria-live="polite" aria-atomic="true">
  <div class="mokugyo-card">
    <div class="mokugyo-stage">
      <div class="mokugyo-ripple"></div>
      <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Mokugyo" />
      <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
    </div>
    <div id="mokugyoText" style="color:var(--gold-bright);font-weight:600">Working…</div>
  </div>
</div>

<div id="installModal" class="modal-bg" role="dialog" aria-modal="true" aria-labelledby="installModalTitle" hidden>
  <div class="modal">
    <h3 id="installModalTitle" style="margin-top:0;color:var(--gold-bright)">Install Roshi's Meta Studio as a Local Desktop App</h3>
    <p style="color:var(--muted);line-height:1.5">
      Run Roshi's Meta Studio in its own dedicated chromeless window directly on <strong>https://{CANONICAL_HOSTNAME}/</strong>.
    </p>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px">
      <button type="button" onclick="dismissInstallModal()">Not now</button>
      <button type="button" class="primary" onclick="triggerPwaInstall()">Install Local App</button>
    </div>
  </div>
</div>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
const PLATFORMS = {platforms_json};
let state = {{
  activePlatform: 'all',
  activeTab: 'overview',
  selectedBrowser: 'chrome',
  status: null,
  deferredInstallPrompt: null,
}};

function showLoader(msg) {{
  document.getElementById('mokugyoText').textContent = msg || 'Working…';
  document.getElementById('mokugyoLoader').classList.add('show');
}}
function hideLoader() {{
  document.getElementById('mokugyoLoader').classList.remove('show');
}}
function toast(msg) {{
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._toastT);
  window._toastT = setTimeout(() => el.style.display = 'none', 3600);
}}
async function api(path, opts) {{
  const res = await fetch(path, Object.assign({{ headers: {{ 'Content-Type': 'application/json' }} }}, opts || {{}}));
  const data = await res.json().catch(() => ({{}}));
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}}
function esc(s) {{
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

/* Resizable & Collapsible Studio Rails + Theater & Fullscreen */
function initLayoutControls() {{
  const lw = localStorage.getItem('roshi_meta_left_w');
  const rw = localStorage.getItem('roshi_meta_right_w');
  if (lw) document.documentElement.style.setProperty('--left-w', lw + 'px');
  if (rw) document.documentElement.style.setProperty('--right-w', rw + 'px');
  if (localStorage.getItem('roshi_meta_left_col') === '1') document.getElementById('leftRail').classList.add('collapsed');
  if (localStorage.getItem('roshi_meta_right_col') === '1') document.getElementById('rightRail').classList.add('collapsed');

  function bindSplitter(id, side, defW) {{
    const sp = document.getElementById(id);
    sp.addEventListener('dblclick', () => {{
      document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', defW + 'px');
      localStorage.setItem('roshi_meta_' + side + '_w', String(defW));
    }});
    sp.addEventListener('mousedown', (e) => {{
      e.preventDefault();
      sp.classList.add('active');
      const onMove = (ev) => {{
        const w = side === 'left' ? Math.max(190, Math.min(420, ev.clientX)) : Math.max(240, Math.min(560, window.innerWidth - ev.clientX));
        document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', w + 'px');
        localStorage.setItem('roshi_meta_' + side + '_w', String(w));
      }};
      const onUp = () => {{
        sp.classList.remove('active');
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      }};
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    }});
  }}
  bindSplitter('leftSplitter', 'left', 260);
  bindSplitter('rightSplitter', 'right', 350);

  document.addEventListener('keydown', (e) => {{
    const tag = (e.target && e.target.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || (e.target && e.target.isContentEditable)) return;
    if (e.key === 't' || e.key === 'T') toggleTheater();
    if (e.key === 'f' || e.key === 'F') toggleFullscreen();
  }});
}}
function toggleRail(side) {{
  const el = document.getElementById(side === 'left' ? 'leftRail' : 'rightRail');
  const collapsed = el.classList.toggle('collapsed');
  const btn = document.getElementById(side === 'left' ? 'toggleLeftBtn' : 'toggleRightBtn');
  if (btn) btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  localStorage.setItem('roshi_meta_' + side + '_col', collapsed ? '1' : '0');
}}
function toggleTheater() {{
  const on = document.body.classList.toggle('theater');
  const btn = document.getElementById('toggleTheaterBtn');
  if (btn) btn.setAttribute('aria-pressed', on ? 'true' : 'false');
}}
function toggleFullscreen() {{
  if (!document.fullscreenElement) {{
    document.body.classList.add('theater');
    document.documentElement.requestFullscreen().catch(() => {{}});
  }} else {{
    document.exitFullscreen().catch(() => {{}});
  }}
}}
document.addEventListener('fullscreenchange', () => {{
  if (!document.fullscreenElement) document.body.classList.remove('theater');
}});

/* Canonical HTTPS Origin Guard for PWA Install */
function isCanonicalOrigin() {{
  return window.location.protocol === 'https:' && window.location.hostname.toLowerCase() === '{CANONICAL_HOSTNAME}';
}}
window.addEventListener('beforeinstallprompt', (e) => {{
  if (!isCanonicalOrigin()) return;
  e.preventDefault();
  state.deferredInstallPrompt = e;
  document.getElementById('installAppBtn').style.display = 'inline-flex';
}});
let modalLastFocus = null;
function openInstallModal() {{
  if (!isCanonicalOrigin()) return;
  const m = document.getElementById('installModal');
  if (!m) return;
  modalLastFocus = document.activeElement;
  m.hidden = false;
  m.classList.add('show');
  const f = m.querySelector('button:not([disabled])');
  if (f) f.focus();
}}
async function dismissInstallModal() {{
  const m = document.getElementById('installModal');
  if (m) {{ m.classList.remove('show'); m.hidden = true; }}
  if (modalLastFocus && typeof modalLastFocus.focus === 'function') {{ try {{ modalLastFocus.focus(); }} catch (_) {{}} }}
  modalLastFocus = null;
  await api('/api/v1/app/dismiss-install', {{ method: 'POST', body: '{{}}' }}).catch(() => {{}});
}}
async function triggerPwaInstall() {{
  if (state.deferredInstallPrompt) {{
    state.deferredInstallPrompt.prompt();
    await state.deferredInstallPrompt.userChoice;
  }}
  await api('/api/v1/app/install', {{ method: 'POST', body: '{{}}' }}).catch(() => {{}});
  const m = document.getElementById('installModal');
  if (m) {{ m.classList.remove('show'); m.hidden = true; }}
  document.getElementById('installAppBtn').style.display = 'none';
  toast('Roshi Meta Studio registered as local desktop app.');
}}
document.addEventListener('keydown', (e) => {{
  const m = document.getElementById('installModal');
  if (!m || !m.classList.contains('show')) return;
  if (e.key === 'Escape') {{ e.preventDefault(); dismissInstallModal(); return; }}
  if (e.key === 'Tab') {{
    const f = Array.from(m.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'));
    if (f.length) {{
      if (e.shiftKey && document.activeElement === f[0]) {{ e.preventDefault(); f[f.length - 1].focus(); }}
      else if (!e.shiftKey && document.activeElement === f[f.length - 1]) {{ e.preventDefault(); f[0].focus(); }}
    }}
  }}
}});

function renderPlatformRail() {{
  const el = document.getElementById('platformList');
  const byP = (state.status && state.status.vault && state.status.vault.by_platform) || {{}};
  let html = `<button class="plat-btn ${{state.activePlatform==='all'?'active':''}}" onclick="selectPlatform('all')">
    <span><span class="dot" style="background:var(--gold)"></span>All Meta Platforms</span>
    <span class="badge gold">${{(state.status?.vault?.counts?.posts||0)+(state.status?.vault?.counts?.messages||0)}}</span>
  </button>`;
  for (const [k, info] of Object.entries(PLATFORMS)) {{
    const c = byP[k] || {{}};
    const total = (c.posts || 0) + (c.messages || 0);
    html += `<button class="plat-btn ${{state.activePlatform===k?'active':''}}" onclick="selectPlatform('${{k}}')">
      <span><span class="dot" style="background:${{info.accent}}"></span>${{esc(info.label)}}</span>
      <span class="badge">${{total}}</span>
    </button>`;
  }}
  el.innerHTML = html;
}}

function selectPlatform(p) {{
  state.activePlatform = p;
  renderPlatformRail();
  renderTab();
}}
function switchTab(t, focusTab) {{
  state.activeTab = t;
  document.querySelectorAll('#studioTabs [role="tab"]').forEach(b => {{
    const active = b.dataset.tab === t;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', active ? 'true' : 'false');
    b.setAttribute('tabindex', active ? '0' : '-1');
    if (active && focusTab) b.focus();
  }});
  const panel = document.getElementById('tabContent');
  if (panel) panel.setAttribute('aria-labelledby', 'tab-btn-' + t);
  renderTab();
}}
(function wireStudioTabs() {{
  const bar = document.getElementById('studioTabs');
  if (!bar) return;
  bar.addEventListener('keydown', (e) => {{
    const tabs = Array.from(bar.querySelectorAll('[role="tab"]'));
    const idx = tabs.indexOf(document.activeElement);
    if (idx === -1) return;
    let nextIdx = -1;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') nextIdx = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = tabs.length - 1;
    if (nextIdx >= 0) {{ e.preventDefault(); switchTab(tabs[nextIdx].dataset.tab, true); }}
  }});
}})();

async function refreshStatus() {{
  state.status = await api('/api/v1/status');
  const h = state.status.hosting || {{}};
  const badge = document.getElementById('hostingBadge');
  badge.textContent = h.mode === 'intranet' ? 'INTRANET (LAN)' : 'LOCAL ONLY';
  badge.className = 'pill ' + (h.mode === 'intranet' ? 'lan' : 'local');

  renderPlatformRail();
  const eco = state.status.ecosystem || {{}};
  const tb = state.status.browser?.twin_bridge || {{}};
  document.getElementById('ecoBox').innerHTML = `
    <div>Server Manager: <strong style="color:${{eco.server_manager_online?'var(--green)':'var(--muted)'}}">${{eco.server_manager_online?'Online':'Offline'}}</strong></div>
    <div>TWiN's Bridge: <strong style="color:${{tb.connected?'var(--green)':'var(--gold)'}}">${{tb.connected?'Connected':'Standby'}}</strong></div>
    <div>Model Manager: <strong>${{eco.model_manager_online?'Online':'Offline'}}</strong></div>
    <div>Agent Board: <strong>${{eco.agent_board_online?'Online':'Offline'}}</strong></div>
    <div>Canonical URL: <a href="{CANONICAL_URL}/">{CANONICAL_URL}/</a></div>
  `;

  const accs = await api('/api/v1/accounts');
  document.getElementById('accountMiniList').innerHTML = (accs.accounts || []).length
    ? accs.accounts.map(a => `<div style="margin-bottom:5px"><strong>${{esc(a.display_name || a.account_id)}}</strong><br/><span style="font-size:11px">${{esc(a.platform)}} · ${{esc(a.connection_mode)}}</span></div>`).join('')
    : 'No accounts connected yet. Open <b>Connect &amp; Import</b>.';

  const aud = await api('/api/v1/audit?limit=6');
  document.getElementById('auditMini').innerHTML = (aud.entries || []).length
    ? aud.entries.map(e => `<div style="margin-bottom:6px;border-bottom:1px solid var(--border-soft);padding-bottom:4px">
        <span class="badge ${{e.dry_run?'gold':'green'}}">${{e.dry_run?'DRY-RUN':esc(e.status)}}</span>
        <span>${{esc(e.action)}}</span><br/><span>${{esc(e.summary)}}</span>
      </div>`).join('')
    : 'No audit entries yet.';

  if (isCanonicalOrigin() && state.status.app_install && !state.status.app_install.installed) {{
    document.getElementById('installAppBtn').style.display = 'inline-flex';
  }}
}}

async function renderTab() {{
  const box = document.getElementById('tabContent');
  const pf = state.activePlatform === 'all' ? '' : ('?platform=' + encodeURIComponent(state.activePlatform));
  if (state.activeTab === 'overview') {{
    const c = state.status?.vault?.counts || {{}};
    box.innerHTML = `
      <div class="card">
        <h3>Unified Meta Suite Vault <span class="badge gold">v{__version__}</span></h3>
        <div class="stats-grid">
          <div class="stat"><div class="num">${{c.accounts||0}}</div><div class="lbl">Connected Accounts</div></div>
          <div class="stat"><div class="num">${{c.conversations||0}}</div><div class="lbl">Inbox Threads</div></div>
          <div class="stat"><div class="num">${{c.messages||0}}</div><div class="lbl">Vaulted Messages</div></div>
          <div class="stat"><div class="num">${{c.posts||0}}</div><div class="lbl">Posts / Reels / Threads</div></div>
          <div class="stat"><div class="num">${{c.comments||0}}</div><div class="lbl">Comments</div></div>
          <div class="stat"><div class="num">${{c.drafts||0}}</div><div class="lbl">Staged Drafts</div></div>
        </div>
      </div>
      <div class="card">
        <h3>Supported Meta Surfaces &amp; Modes</h3>
        <p style="color:var(--muted);margin:0;line-height:1.6">
          <strong>Facebook · Messenger · Instagram · Threads · WhatsApp Web · Meta Business Suite</strong> — powered by
          <strong>TWiN's Bridge MV3</strong> (zero CDP prompts), <strong>Official Meta Graph &amp; Threads APIs</strong> (DPAPI-encrypted tokens),
          and our <strong>Offline Meta Export (ZIP/JSON/WhatsApp TXT) Importer</strong> with automatic mojibake repair and SHA-256 chain-of-custody.
        </p>
      </div>`;
  }} else if (state.activeTab === 'inbox') {{
    const data = await api('/api/v1/conversations' + pf);
    const items = data.conversations || [];
    box.innerHTML = `<div class="card"><h3>Unified Inbox (Messenger · Instagram DMs · WhatsApp)</h3>
      ${{items.length ? items.map(c => `<div class="item-row" onclick="loadThread('${{esc(c.conversation_id)}}')" style="cursor:pointer">
        <div class="meta-line"><span class="badge">${{esc(c.platform)}}</span><span>${{esc(c.last_message_at)}}</span></div>
        <div style="font-weight:600">${{esc(c.title || c.conversation_id)}}</div>
        <div style="color:var(--muted);margin-top:3px">${{esc(c.last_snippet)}}</div>
      </div>`).join('') : '<p style="color:var(--muted)">No vaulted conversations yet. Sync via TWiN&#39;s Bridge or import a Meta export.</p>'}}
      <div id="threadMessages"></div>
    </div>`;
  }} else if (state.activeTab === 'posts') {{
    const data = await api('/api/v1/posts' + pf);
    const items = data.posts || [];
    box.innerHTML = `<div class="card"><h3>Posts, Reels, Stories &amp; Threads</h3>
      ${{items.length ? items.map(p => `<div class="item-row">
        <div class="meta-line"><span class="badge">${{esc(p.platform)}}</span><span class="badge gold">${{esc(p.post_type)}}</span><span>${{esc(p.author_name)}}</span><span>${{esc(p.published_at)}}</span></div>
        <div style="white-space:pre-wrap">${{esc(p.body || p.title)}}</div>
        <div class="meta-line" style="margin-top:6px"><span>❤ ${{p.likes_count}}</span><span>💬 ${{p.comments_count}}</span><span>↻ ${{p.shares_count}}</span><span>SHA-256: ${{esc((p.sha256||'').slice(0,12))}}</span></div>
      </div>`).join('') : '<p style="color:var(--muted)">No vaulted posts yet.</p>'}}
    </div>`;
  }} else if (state.activeTab === 'insights') {{
    const data = await api('/api/v1/insights' + pf);
    const items = data.insights || [];
    box.innerHTML = `<div class="card"><h3>Meta Business Suite &amp; Creator Insights</h3>
      ${{items.length ? items.map(s => `<div class="item-row">
        <div class="meta-line"><span class="badge">${{esc(s.platform)}}</span><span>${{esc(s.entity_name)}}</span><span>${{esc(s.metric_date)}}</span></div>
        <div>Followers: <b>${{s.followers}}</b> · Reach: <b>${{s.reach}}</b> · Impressions: <b>${{s.impressions}}</b> · Engagements: <b>${{s.engagements}}</b> · Ad Spend: <b>$${{Number(s.ad_spend_usd||0).toFixed(2)}}</b></div>
      </div>`).join('') : '<p style="color:var(--muted)">No insights snapshots yet. Connect a Facebook Page, Instagram Business, or Threads API token to pull live analytics.</p>'}}
    </div>`;
  }} else if (state.activeTab === 'drafts') {{
    const data = await api('/api/v1/drafts' + pf);
    const items = data.drafts || [];
    box.innerHTML = `<div class="card"><h3>Staged Drafts &amp; Scheduled Items</h3>
      ${{items.length ? items.map(d => `<div class="item-row">
        <div class="meta-line"><span class="badge gold">${{esc(d.platform)}}</span><span class="badge">${{esc(d.kind)}}</span><span>Status: ${{esc(d.status)}}</span></div>
        <div style="white-space:pre-wrap">${{esc(d.body)}}</div>
      </div>`).join('') : '<p style="color:var(--muted)">No staged drafts. Use the Dry-Run Safe Composer on the right rail to stage a preview.</p>'}}
    </div>`;
  }} else if (state.activeTab === 'connect') {{
    const browsers = state.status?.browser?.installed_browsers || [{{ id: 'chrome', name: 'Google Chrome' }}];
    box.innerHTML = `
      <div class="card">
        <h3>1. Live Signed-In Browser Session (TWiN's Bridge First)</h3>
        <div class="browser-grid">
          ${{browsers.map(b => `<div class="browser-card ${{state.selectedBrowser===b.id?'selected':''}}" onclick="pickBrowser('${{esc(b.id)}}','${{esc(b.name)}}')">
            <strong>${{esc(b.name)}}</strong>
            <span style="font-size:11px;color:var(--green)">${{state.selectedBrowser===b.id?'✓ Active':'Click to select'}}</span>
          </div>`).join('')}}
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          ${{Object.entries(PLATFORMS).map(([k, v]) => `<button class="cyan-btn" onclick="connectBrowserPlatform('${{k}}')">Connect ${{esc(v.label)}} via <span class="picked-browser-lbl">Chrome</span></button>`).join('')}}
        </div>
      </div>
      <div class="card">
        <h3>2. Official Meta Graph / Instagram / Threads / WhatsApp Cloud API</h3>
        <div class="form-row"><label>Platform</label><select id="tokPlat"><option value="facebook">Facebook Page / Business Suite</option><option value="instagram">Instagram Graph API</option><option value="threads">Threads API</option><option value="whatsapp">WhatsApp Cloud API</option></select></div>
        <div class="form-row"><label>Account Label / ID</label><input id="tokAcc" placeholder="e.g. facebook:my_page" /></div>
        <div class="form-row"><label>Access Token (Stored DPAPI-Encrypted Locally)</label><input id="tokVal" type="password" placeholder="Paste Graph / Threads access token" /></div>
        <div class="form-row"><label>Optional Page ID / IG Business ID / WhatsApp Phone Number ID</label><input id="tokExt" placeholder="Optional numeric ID" /></div>
        <button class="primary" onclick="saveApiToken()">Encrypt &amp; Save API Token</button>
      </div>
      <div class="card">
        <h3>3. Offline Meta Data Export Importer (ZIP / Folder / JSON / WhatsApp TXT)</h3>
        <div class="form-row"><label>Local Path to Meta Export ZIP, Folder, JSON, or WhatsApp .txt</label><input id="impPath" placeholder="e.g. ~/Downloads/facebook-export.zip" /></div>
        <button class="primary" onclick="runImport()">Import Into Local FTS5 Vault</button>
      </div>`;
  }} else if (state.activeTab === 'privacy') {{
    const pol = await api('/api/v1/policy');
    const wr = await api('/api/v1/watch-rules');
    box.innerHTML = `
      <div class="card">
        <h3>Privacy Policy &amp; Safety Guardrails <span class="badge ${{pol.locked?'gold':'green'}}">${{pol.locked?'CLI-LOCKED':'Editable'}}</span></h3>
        <div style="color:var(--muted);margin-bottom:8px">Read-Only Mode: <strong>${{pol.read_only_mode?'ENABLED':'OFF (Dry-Run Gated)'}}</strong> · Require Confirmation: <strong>${{pol.require_dry_run_confirmation?'YES':'NO'}}</strong></div>
        <button onclick="toggleReadOnly(${{!pol.read_only_mode}})">${{pol.read_only_mode?'Disable Read-Only Mode':'Enable Strict Read-Only Mode'}}</button>
      </div>
      <div class="card">
        <h3>Watch Rules</h3>
        <div style="display:flex;gap:6px;margin-bottom:10px">
          <input id="wrName" placeholder="Rule name" /><input id="wrKw" placeholder="Keyword to watch" />
          <button class="primary" onclick="addWatchRule()">Add</button>
        </div>
        ${{(wr.rules||[]).map(r => `<div class="item-row"><strong>${{esc(r.name)}}</strong> · ${{esc(r.platform)}} · keyword: <code>${{esc(r.keyword)}}</code> · hits: ${{r.hits_count}}</div>`).join('') || '<p style="color:var(--muted)">No watch rules yet.</p>'}}
      </div>`;
  }} else if (state.activeTab === 'hosting') {{
    const h = state.status?.hosting || {{}};
    let shareHtml = '';
    if (h.mode === 'intranet') {{
      const sh = await api('/api/v1/hosting/share').catch(() => null);
      if (sh && sh.qr_svg) {{
        shareHtml = `<div style="margin-top:12px;display:flex;gap:16px;align-items:center;flex-wrap:wrap">
          <div style="background:#fff;padding:8px;border-radius:10px;width:170px">${{sh.qr_svg}}</div>
          <div style="font-size:12px;color:var(--muted)">Scan on phone/tablet on the same Wi-Fi.<br/>mDNS URL: <code>${{esc(sh.mdns_url || sh.primary_url || '')}}</code></div>
        </div>`;
      }}
    }}
    box.innerHTML = `<div class="card">
      <h3>Local-Only &amp; Opt-In Intranet (LAN) Hosting</h3>
      <p style="color:var(--muted)">Current Mode: <strong>${{esc(h.mode)}}</strong> · Canonical URL: <a href="{CANONICAL_URL}/">{CANONICAL_URL}/</a></p>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="primary" onclick="toggleIntranet(${{h.mode!=='intranet'}})">${{h.mode==='intranet'?'Switch to Local-Only':'Enable Intranet (LAN) + QR'}}</button>
        <button onclick="rotateLanToken()">Rotate Bearer Token</button>
      </div>
      ${{shareHtml}}
    </div>`;
  }}
}}

function pickBrowser(id, name) {{
  state.selectedBrowser = id;
  document.querySelectorAll('.browser-card').forEach(c => c.classList.remove('selected'));
  event.currentTarget.classList.add('selected');
  document.querySelectorAll('.picked-browser-lbl').forEach(s => s.textContent = name);
  api('/api/v1/browser/prefer', {{ method: 'POST', body: JSON.stringify({{ browser_id: id }}) }}).catch(() => {{}});
}}
async function connectBrowserPlatform(platform) {{
  showLoader('Connecting ' + platform + ' via TWiN&#39;s Bridge…');
  try {{
    const r = await api('/api/v1/accounts/connect-browser', {{ method: 'POST', body: JSON.stringify({{ platform, browser_id: state.selectedBrowser }}) }});
    toast(r.status === 'connected' ? ('Connected ' + platform + '!') : (r.message || r.error || r.status));
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function syncCurrentPlatform() {{
  const plat = state.activePlatform === 'all' ? 'facebook' : state.activePlatform;
  showLoader('Syncing ' + plat + '…');
  try {{
    const r = await api('/api/v1/sync', {{ method: 'POST', body: JSON.stringify({{ platform: plat }}) }});
    toast('Sync complete: ' + JSON.stringify(r.synced || r.status));
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function loadThread(cid) {{
  const res = await api('/api/v1/messages?conversation_id=' + encodeURIComponent(cid));
  document.getElementById('threadMessages').innerHTML = '<h4 style="color:var(--gold-bright)">Messages</h4>' +
    (res.messages || []).map(m => `<div class="item-row"><strong>${{esc(m.sender_name)}}</strong> <span style="color:var(--muted);font-size:11px">${{esc(m.sent_at)}}</span><div>${{esc(m.body)}}</div></div>`).join('');
}}
async function runSearch() {{
  const q = document.getElementById('globalSearch').value.trim();
  if (!q) return;
  showLoader('Searching Meta FTS5 vault…');
  try {{
    const data = await api('/api/v1/search?q=' + encodeURIComponent(q));
    const box = document.getElementById('tabContent');
    box.innerHTML = `<div class="card"><h3>Search Results for "${{esc(q)}}" (${{(data.results||[]).length}})</h3>
      ${{(data.results||[]).map(r => `<div class="item-row"><div class="meta-line"><span class="badge">${{esc(r.platform)}}</span><span class="badge gold">${{esc(r.item_type)}}</span><span>${{esc(r.author)}}</span><span>${{esc(r.timestamp)}}</span></div><div>${{esc(r.snippet)}}</div></div>`).join('') || '<p style="color:var(--muted)">No matches found.</p>'}}
    </div>`;
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function stageDraftPreview() {{
  const platform = document.getElementById('compPlatform').value;
  const target = document.getElementById('compTarget').value.trim();
  const body = document.getElementById('compBody').value.trim();
  if (!body) return toast('Enter text first.');
  const r = await api('/api/v1/drafts', {{ method: 'POST', body: JSON.stringify({{ platform, target_label: target, body, kind: (platform==='messenger'||platform==='whatsapp')?'message':'post' }}) }});
  toast('Staged dry-run draft ' + r.draft.draft_id);
  document.getElementById('compBody').value = '';
  await refreshStatus(); renderTab();
}}
async function saveApiToken() {{
  const platform = document.getElementById('tokPlat').value;
  const account_id = document.getElementById('tokAcc').value.trim() || (platform + ':api');
  const access_token = document.getElementById('tokVal').value.trim();
  const ext = document.getElementById('tokExt').value.trim();
  if (!access_token) return toast('Paste an access token first.');
  const payload = {{ platform, account_id, access_token }};
  if (platform === 'instagram') payload.ig_business_id = ext;
  else if (platform === 'whatsapp') payload.whatsapp_phone_number_id = ext;
  else if (platform === 'threads') payload.threads_user_id = ext;
  else payload.page_id = ext;
  await api('/api/v1/accounts/api-token', {{ method: 'POST', body: JSON.stringify(payload) }});
  document.getElementById('tokVal').value = '';
  toast('Token encrypted and stored safely.');
  await refreshStatus();
}}
async function runImport() {{
  const path = document.getElementById('impPath').value.trim();
  if (!path) return toast('Enter a local file or folder path.');
  showLoader('Importing Meta export into FTS5 vault…');
  try {{
    const r = await api('/api/v1/import', {{ method: 'POST', body: JSON.stringify({{ source_path: path }}) }});
    toast('Imported: ' + JSON.stringify(r.totals));
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function exportBundle() {{
  showLoader('Generating SHA-256 verified archive bundle…');
  try {{
    const r = await api('/api/v1/export', {{ method: 'POST', body: JSON.stringify({{ platform: state.activePlatform==='all'?null:state.activePlatform }}) }});
    toast('Exported bundle (' + r.manifest_sha256.slice(0,12) + ')');
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function toggleReadOnly(val) {{
  try {{
    await api('/api/v1/policy', {{ method: 'POST', body: JSON.stringify({{ read_only_mode: val }}) }});
    toast('Policy updated.');
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }}
}}
async function addWatchRule() {{
  const name = document.getElementById('wrName').value.trim();
  const keyword = document.getElementById('wrKw').value.trim();
  if (!name) return toast('Enter rule name.');
  await api('/api/v1/watch-rules', {{ method: 'POST', body: JSON.stringify({{ name, keyword, platform: state.activePlatform }}) }});
  toast('Watch rule added.');
  renderTab();
}}
async function toggleIntranet(enable) {{
  await api('/api/v1/hosting', {{ method: 'POST', body: JSON.stringify({{ action: enable?'enable_intranet':'disable_intranet' }}) }});
  toast(enable ? 'Intranet (LAN) mode enabled.' : 'Switched back to Local-Only.');
  await refreshStatus(); renderTab();
}}
async function rotateLanToken() {{
  await api('/api/v1/hosting', {{ method: 'POST', body: JSON.stringify({{ action: 'rotate_token' }}) }});
  toast('Rotated Bearer token (previous LAN sessions revoked).');
  await refreshStatus(); renderTab();
}}

const STUDIO_LOCALES = ['en','es','fr','de','ja','ko','zh','ar','pt','hi'];
const STUDIO_I18N = {{
  en: {{ skip_main: 'Skip to live Meta Studio workspace', studio_title: "Roshi's Meta Studio" }},
  es: {{ skip_main: 'Saltar al espacio de trabajo Meta', studio_title: 'Estudio Meta de Roshi' }},
  fr: {{ skip_main: 'Aller à l’espace de travail Meta', studio_title: 'Studio Meta de Roshi' }},
  de: {{ skip_main: 'Zum Meta-Arbeitsbereich springen', studio_title: 'Roshis Meta Studio' }},
  ja: {{ skip_main: 'Meta ワークスペースへ移動', studio_title: 'Roshi Meta スタジオ' }},
  ko: {{ skip_main: 'Meta 작업 공간으로 건너뛰기', studio_title: 'Roshi Meta 스튜디오' }},
  zh: {{ skip_main: '跳到 Meta 工作区', studio_title: 'Roshi Meta 工作室' }},
  ar: {{ skip_main: 'تخطي إلى مساحة عمل Meta', studio_title: 'استوديو Meta من Roshi' }},
  pt: {{ skip_main: 'Ir para o espaço de trabalho Meta', studio_title: 'Estúdio Meta da Roshi' }},
  hi: {{ skip_main: 'Meta कार्यक्षेत्र पर जाएं', studio_title: 'Roshi Meta स्टूडियो' }}
}};
function normStudioLoc(t) {{
  if (!t) return '';
  const raw = String(t).trim().replace(/_/g, '-');
  try {{
    if (typeof Intl !== 'undefined' && typeof Intl.Locale === 'function') {{
      const b = (new Intl.Locale(raw)).language.toLowerCase();
      if (STUDIO_LOCALES.includes(b)) return b;
    }}
  }} catch (_) {{}}
  const sub = raw.split('-')[0].toLowerCase();
  return STUDIO_LOCALES.includes(sub) ? sub : '';
}}
function initStudioLoc() {{
  try {{ const q = normStudioLoc(new URLSearchParams(window.location.search || '').get('lang')); if (q) return q; }} catch (_) {{}}
  try {{ const sv = normStudioLoc(localStorage.getItem('roshi_locale')); if (sv) return sv; }} catch (_) {{}}
  const arr = [...(Array.isArray(navigator.languages) ? navigator.languages : []), navigator.language].filter(Boolean);
  for (const tag of arr) {{ const hit = normStudioLoc(tag); if (hit) return hit; }}
  return 'en';
}}
function applyStudioLoc(code, announce) {{
  const l = normStudioLoc(code) || 'en';
  const d = STUDIO_I18N[l] || STUDIO_I18N.en;
  document.documentElement.lang = l;
  document.documentElement.dir = l === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach(el => {{
    const k = el.getAttribute('data-i18n');
    if (k && d[k]) el.textContent = d[k];
  }});
  const sel = document.getElementById('studioLangSelect');
  if (sel) sel.value = l;
  if (announce) {{
    const st = document.getElementById('studioLiveStatus');
    if (st) st.textContent = 'Language switched to ' + l;
  }}
}}
applyStudioLoc(initStudioLoc(), false);
const langSel = document.getElementById('studioLangSelect');
if (langSel) {{
  langSel.addEventListener('change', () => {{
    applyStudioLoc(langSel.value, true);
    try {{ localStorage.setItem('roshi_locale', langSel.value); }} catch (_) {{}}
  }});
}}

if ('serviceWorker' in navigator && isCanonicalOrigin()) {{
  navigator.serviceWorker.register('/sw.js').catch(() => {{}});
}}
initLayoutControls();
refreshStatus().then(renderTab);
</script>
</body>
</html>
"""


def create_dashboard_handler(
    *,
    vault: MetaVault,
    state_dir: Path | None = None,
    port: int = DEFAULT_PORT,
) -> type[BaseHTTPRequestHandler]:
    cfg_dir = state_dir or get_default_config_dir()
    graph = MetaGraphClient(vault=vault, config_dir=cfg_dir)
    browser = MetaBrowserController(vault=vault, config_dir=cfg_dir)

    class MetaDashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _client_ip(self) -> str:
            return str((self.client_address or ("127.0.0.1", 0))[0])

        def _is_loopback(self) -> bool:
            return is_loopback_request(self._client_ip(), self.headers)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, code: int, data: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2_000_000))
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def _check_auth(self) -> bool:
            ok, reason = authorize_request(self._client_ip(), self.headers, cfg_dir)
            if not ok:
                self._send_json(403 if "local_only" in reason else 401, {"error": reason})
                return False
            return True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/api/v1/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": SERVICE_ID,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                    },
                )
                return

            if path == "/manifest.webmanifest":
                self._send_bytes(
                    200,
                    json.dumps(build_web_manifest()).encode("utf-8"),
                    "application/manifest+json; charset=utf-8",
                )
                return

            if path == "/sw.js":
                self._send_bytes(200, SERVICE_WORKER_JS.encode("utf-8"), "application/javascript; charset=utf-8")
                return

            if path.startswith("/assets/"):
                name = Path(path[len("/assets/") :]).name
                fp = (ASSETS_DIR / name).resolve()
                if fp.is_file() and fp.parent == ASSETS_DIR.resolve():
                    ctype, _ = mimetypes.guess_type(str(fp))
                    self._send_bytes(200, fp.read_bytes(), ctype or "application/octet-stream")
                else:
                    self._send_json(404, {"error": "Asset not found"})
                return

            if not self._check_auth():
                return

            if path in ("/", "/index.html"):
                self._send_bytes(200, _render_dashboard_html().encode("utf-8"), "text/html; charset=utf-8")
                return

            if path == "/api/v1/status":
                self._send_json(
                    200,
                    {
                        "service_id": SERVICE_ID,
                        "service_name": SERVICE_NAME,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                        "platforms": list(SUPPORTED_PLATFORMS),
                        "vault": vault.get_stats(),
                        "hosting": get_hosting_status(cfg_dir, port=port),
                        "ecosystem": get_ecosystem_status(),
                        "browser": get_browser_diagnostics(config_dir=cfg_dir),
                        "app_install": get_app_install_status(cfg_dir),
                    },
                )
                return

            if path == "/api/v1/accounts":
                plat = (qs.get("platform") or [""])[0] or None
                self._send_json(200, {"accounts": vault.list_accounts(platform=plat)})
                return

            if path == "/api/v1/conversations":
                plat = (qs.get("platform") or [""])[0] or None
                self._send_json(200, {"conversations": vault.list_conversations(platform=plat, limit=100)})
                return

            if path == "/api/v1/messages":
                cid = (qs.get("conversation_id") or [""])[0]
                if not cid:
                    self._send_json(400, {"error": "conversation_id is required"})
                    return
                try:
                    self._send_json(200, {"messages": vault.get_messages(cid, limit=200)})
                except PolicyViolationError as exc:
                    self._send_json(403, {"error": str(exc)})
                return

            if path == "/api/v1/posts":
                plat = (qs.get("platform") or [""])[0] or None
                self._send_json(200, {"posts": vault.list_posts(platform=plat, limit=100)})
                return

            if path == "/api/v1/comments":
                plat = (qs.get("platform") or [""])[0] or None
                pid = (qs.get("post_id") or [""])[0] or None
                self._send_json(200, {"comments": vault.list_comments(post_id=pid, platform=plat, limit=100)})
                return

            if path == "/api/v1/insights":
                plat = (qs.get("platform") or [""])[0] or None
                self._send_json(200, {"insights": vault.list_insights(platform=plat, limit=100)})
                return

            if path == "/api/v1/drafts":
                plat = (qs.get("platform") or [""])[0] or None
                self._send_json(200, {"drafts": vault.list_drafts(platform=plat, limit=100)})
                return

            if path == "/api/v1/search":
                q = (qs.get("q") or [""])[0]
                plat = (qs.get("platform") or [""])[0] or None
                self._send_json(200, {"query": q, "results": vault.search(q, platform=plat, limit=50)})
                return

            if path == "/api/v1/policy":
                self._send_json(200, load_policy(cfg_dir).to_dict())
                return

            if path == "/api/v1/watch-rules":
                self._send_json(200, {"rules": vault.list_watch_rules()})
                return

            if path == "/api/v1/audit":
                lim = int((qs.get("limit") or ["50"])[0])
                self._send_json(200, {"entries": vault.list_audit_log(limit=lim)})
                return

            if path == "/api/v1/hosting":
                self._send_json(200, get_hosting_status(cfg_dir, port=port))
                return

            if path == "/api/v1/app/status":
                self._send_json(200, get_app_install_status(cfg_dir))
                return

            self._send_json(404, {"error": f"Unknown endpoint: {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if not self._check_auth():
                return

            # Host-only enforcement for all state mutations
            if not self._is_loopback():
                self._send_json(403, {"error": "Mutating actions are host-only and blocked from LAN clients."})
                return

            try:
                body = self._read_json()

                if path == "/api/v1/browser/prefer":
                    res = set_preferred_browser(
                        str(body.get("browser_id") or "chrome"),
                        profile_directory=str(body.get("profile_directory") or ""),
                        config_dir=cfg_dir,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/accounts/connect-browser":
                    res = browser.connect_platform_session(
                        str(body.get("platform") or "facebook"),
                        browser_id=body.get("browser_id"),
                        profile_directory=body.get("profile_directory"),
                        account_hint=body.get("account_hint"),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/accounts/api-token":
                    res = store_api_credentials(
                        account_id=str(body.get("account_id") or ""),
                        platform=str(body.get("platform") or "facebook"),
                        access_token=str(body.get("access_token") or ""),
                        app_id=str(body.get("app_id") or ""),
                        app_secret=str(body.get("app_secret") or ""),
                        page_id=str(body.get("page_id") or ""),
                        ig_business_id=str(body.get("ig_business_id") or ""),
                        threads_user_id=str(body.get("threads_user_id") or ""),
                        whatsapp_phone_number_id=str(body.get("whatsapp_phone_number_id") or ""),
                        display_name=str(body.get("display_name") or ""),
                        handle=str(body.get("handle") or ""),
                        vault=vault,
                        config_dir=cfg_dir,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/sync":
                    plat = str(body.get("platform") or "facebook")
                    acc_id = str(body.get("account_id") or "")
                    mode = str(body.get("mode") or "auto")
                    if mode == "graph_api" or (acc_id and mode == "auto" and acc_id.endswith(":api")):
                        res = graph.sync_graph_account(acc_id, limit=int(body.get("limit") or 25))
                    else:
                        res = browser.sync_browser_platform(plat, limit=int(body.get("limit") or 25))
                    self._send_json(200, res)
                    return

                if path == "/api/v1/drafts":
                    draft = vault.save_draft(
                        platform=str(body.get("platform") or "facebook"),
                        kind=str(body.get("kind") or "post"),
                        body=str(body.get("body") or ""),
                        account_id=str(body.get("account_id") or ""),
                        target_id=str(body.get("target_id") or ""),
                        target_label=str(body.get("target_label") or ""),
                        title=str(body.get("title") or ""),
                        scheduled_for=str(body.get("scheduled_for") or ""),
                    )
                    self._send_json(200, {"status": "saved", "draft": draft})
                    return

                if path == "/api/v1/publish":
                    res = graph.publish_post(
                        platform=str(body.get("platform") or "facebook"),
                        account_id=str(body.get("account_id") or ""),
                        body=str(body.get("body") or ""),
                        media_url=str(body.get("media_url") or ""),
                        link=str(body.get("link") or ""),
                        dry_run=bool(body.get("dry_run", True)),
                        confirm=bool(body.get("confirm", False)),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/messages/send":
                    res = browser.send_browser_message(
                        platform=str(body.get("platform") or "messenger"),
                        recipient_or_thread=str(body.get("recipient") or ""),
                        body=str(body.get("body") or ""),
                        dry_run=bool(body.get("dry_run", True)),
                        confirm=bool(body.get("confirm", False)),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/import":
                    res = import_meta_export(
                        vault,
                        str(body.get("source_path") or ""),
                        platform_hint=body.get("platform_hint"),
                        account_id=str(body.get("account_id") or ""),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/export":
                    res = vault.export_archive_bundle(platform=body.get("platform"))
                    self._send_json(200, res)
                    return

                if path == "/api/v1/watch-rules":
                    rule = vault.add_watch_rule(
                        name=str(body.get("name") or "Watch Rule"),
                        platform=str(body.get("platform") or "all"),
                        keyword=str(body.get("keyword") or ""),
                        sender_filter=str(body.get("sender_filter") or ""),
                        action=str(body.get("action") or "notify_agent_board"),
                    )
                    self._send_json(200, {"status": "created", "rule": rule})
                    return

                if path == "/api/v1/policy":
                    cur = load_policy(cfg_dir)
                    if "read_only_mode" in body:
                        cur.read_only_mode = bool(body["read_only_mode"])
                    if "require_dry_run_confirmation" in body:
                        cur.require_dry_run_confirmation = bool(body["require_dry_run_confirmation"])
                    if "allowed_platforms" in body and isinstance(body["allowed_platforms"], list):
                        cur.allowed_platforms = [str(x) for x in body["allowed_platforms"]]
                    saved = save_policy(cur, cfg_dir, from_cli=False)
                    self._send_json(200, saved.to_dict())
                    return

                if path == "/api/v1/hosting":
                    act = str(body.get("action") or "status").lower()
                    if act == "enable_intranet":
                        self._send_json(200, enable_intranet(cfg_dir, port=port))
                    elif act == "disable_intranet":
                        self._send_json(200, disable_intranet(cfg_dir, port=port))
                    elif act == "rotate_token":
                        self._send_json(200, rotate_token(cfg_dir, port=port))
                    else:
                        self._send_json(200, get_hosting_status(cfg_dir, port=port))
                    return

                if path == "/api/v1/app/install":
                    self._send_json(200, mark_app_install_state(installed=True, dismissed=False, state_dir=cfg_dir))
                    return

                if path == "/api/v1/app/dismiss-install":
                    self._send_json(200, mark_app_install_state(dismissed=True, state_dir=cfg_dir))
                    return

                if path == "/api/v1/app/open":
                    self._send_json(200, open_dashboard_window(port=port))
                    return

                self._send_json(404, {"error": f"Unknown endpoint: {path}"})
            except (PolicyLockedError, PolicyViolationError) as exc:
                self._send_json(403, {"error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

    def _get_lan_state(handler: Any) -> dict[str, Any]:
        hcfg = load_hosting_config(cfg_dir)
        actual_p = port
        try:
            actual_p = int(handler.server.server_address[1])
        except Exception:
            pass
        return {
            "intranet_enabled": hcfg.get("mode") == "intranet",
            "require_auth": bool(hcfg.get("require_auth", True)),
            "bearer_token": str(hcfg.get("bearer_token") or ""),
            "port": actual_p,
        }

    return wrap_handler_with_lan_share(
        MetaDashboardHandler,
        service_name=SERVICE_NAME,
        local_hostname=CANONICAL_HOSTNAME,
        get_state_fn=_get_lan_state,
    )


def serve_dashboard(
    *,
    port: int = DEFAULT_PORT,
    state_dir: Path | None = None,
    vault_path: Path | None = None,
    blocking: bool = True,
) -> tuple[Any, int]:
    cfg_dir = state_dir or get_default_config_dir()
    vault = MetaVault(db_path=vault_path, config_dir=cfg_dir)
    hcfg = load_hosting_config(cfg_dir)
    bind_host = "0.0.0.0" if hcfg.get("mode") == "intranet" else "127.0.0.1"
    handler_cls = create_dashboard_handler(vault=vault, state_dir=cfg_dir, port=port)
    httpd, actual_port, _fell_back = bind_http_server_with_fallback(
        ThreadingHTTPServer, bind_host, int(port), handler_cls
    )
    if port != 0:
        register_with_server_manager(
            port=actual_port,
            expected_exposure="intranet" if hcfg.get("mode") == "intranet" else "local_only",
        )
    if blocking:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
    else:
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
    return httpd, actual_port
