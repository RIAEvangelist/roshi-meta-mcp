<!-- mcp-name: io.github.RIAEvangelist/roshi-meta-mcp -->

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-meta-mcp/">
    <img src="assets/roshi-meta-mcp-header.png" alt="Roshi's Meta MCP — Facebook, Messenger, Instagram, Threads, WhatsApp & Business Suite" width="100%" />
  </a>
</p>

<h1 align="center">Roshi's Meta MCP</h1>

<p align="center">
  <strong>100% Local-First Unified Meta Suite MCP — Facebook, Messenger, Instagram, Threads, WhatsApp Web &amp; Meta Business Suite</strong><br/>
  TWiN's Bridge Live Sessions · DPAPI-Encrypted Graph &amp; Threads APIs · Offline Export Importer · SHA-256 SQLite FTS5 Vault · Dry-Run-Safe Studio
</p>

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-meta-mcp/"><strong>Documentation Site</strong></a> ·
  <a href="https://riaevangelist.github.io/roshi-meta-mcp/platforms.html">Platforms &amp; Modes</a> ·
  <a href="https://riaevangelist.github.io/roshi-meta-mcp/tools.html">MCP Tools &amp; CLI</a> ·
  <a href="https://riaevangelist.github.io/roshi-meta-mcp/security.html">Privacy &amp; Safety</a> ·
  <a href="https://github.com/RIAEvangelist/roshi-meta-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.2-d4a853?style=flat-square" alt="Version 0.1.2" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square" alt="Python >=3.10" />
  <img src="https://img.shields.io/badge/MCP-2.x-d4a853?style=flat-square" alt="MCP 2.x" />
  <img src="https://img.shields.io/badge/AI%20Hosts-Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20OpenClaw%20%7C%20VS%20Code-0e192c?style=flat-square" alt="Multi-AI Hosts" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-34d399?style=flat-square" alt="Windows | macOS | Linux" />
  <img src="https://img.shields.io/badge/license-MIT-94a3b8?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <strong>Available On:</strong>
  <a href="https://github.com/RIAEvangelist/roshi-meta-mcp">GitHub</a> ·
  <a href="https://pypi.org/project/roshi-meta-mcp/">PyPI</a> ·
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-meta-mcp">Official MCP Registry</a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-meta-mcp">Glama Directory</a>
</p>


<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-meta-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-meta-mcp/badge" alt="Roshi's Meta MCP on Glama" />
  </a>
</p>

> **100% Local-First Notice:** `roshi-meta-mcp` is designed to be **installed and run locally on your own machine, device, or private server** — never a cloud SaaS. All encrypted API tokens, SQLite FTS5 vaults, watch rules, and SHA-256 export bundles stay strictly on hardware you control (`%LOCALAPPDATA%\TWiN\Roshi-MCP\meta\` on Windows, `~/Library/Application Support/TWiN/Roshi-MCP/meta/` on macOS, `~/.local/share/TWiN/Roshi-MCP/meta/` on Linux). Optional Intranet (LAN) Studio access is strictly opt-in with Bearer authentication and offline QR pairing.

---

## Unified Meta Suite Coverage

| Platform | Live Browser (TWiN's Bridge) | Official Graph / Threads / Cloud API | Offline Export Importer | Dry-Run-Safe Outbound |
|---|---|---|---|---|
| **Facebook** | Timeline, Pages, Groups sync | Page Posts, Comments, Page Insights, Scheduling | Facebook DYI JSON / ZIP (auto-mojibake fix) | Dry-run staged Page posts & replies |
| **Messenger** | Live Inbox & Thread sync | — | Messenger `messages/inbox/*.json` | Dry-run-gated live browser DMs |
| **Instagram** | Feed, Reels, Direct Inbox sync | IG Media, Reels, Insights, 2-step Publishing | Instagram DYI JSON / ZIP | Dry-run-gated IG posts, replies & DMs |
| **Threads** | Live Threads feed sync | `graph.threads.net` Profile, Posts, 2-step Publish | Threads JSON exports | Dry-run-gated Threads publishing |
| **WhatsApp** | WhatsApp Web Inbox sync | WhatsApp Cloud API messaging | WhatsApp `.txt` & `.zip` chat exports | Dry-run-gated Web & Cloud messages |
| **Meta Business Suite** | Live Business Suite sync | Pages, IG Business, Ad/Insights snapshots | Cross-surface JSON/CSV/MD archive | Scheduled drafts & insights rollups |

---

## Key Capabilities

- **First-Class Multi-AI & Open-Source Support**: Built for **Hermes, OpenClaw, goose, Cline, Continue, Ollama/local agents, VS Code / GitHub Copilot, Antigravity, Claude Code, and Codex** via standard MCP (`stdio` + Streamable HTTP), standalone `roshi-meta-cli`, and a local REST API (`https://roshi.meta.local/`).
- **TWiN's Bridge First (Zero CDP Prompts, Zero Browser Freeze)**: Uses **TWiN's Bridge MV3** extension first to inspect and sync your signed-in Chrome/Edge sessions without triggering remote-debugging banners or freezing your browser.
- **DPAPI / Authenticated Encrypted Token Vault**: Official Meta Graph API, Instagram Graph API, Threads API, and WhatsApp Cloud API tokens are encrypted at rest via Windows DPAPI (or `0600` PBKDF2-HMAC-SHA256 on macOS/Linux) and scrubbed from all logs and errors.
- **Offline Meta Data Export Importer**: Drop any Facebook/Instagram/Threads "Download Your Information" ZIP, folder, JSON, or WhatsApp `.txt` export to ingest years of history into SQLite FTS5 — automatically fixing Meta's Latin-1 UTF-8 mojibake.
- **Dry-Run-Gated Mutations & CLI-Locked Privacy Policy**: Every outbound post, reply, or message defaults to `dry_run=True` preview and requires explicit `dry_run=False, confirm=True`. Lock ignore lists, redaction rules, or strict `read_only_mode` from the CLI (`roshi-meta-cli policy lock`).
- **Roshi's Meta Studio Dashboard (`https://roshi.meta.local/`)**: Resizable/collapsible side rails, Theater (`T`) and Fullscreen (`F`) modes, Zen Mokugyo loader, offline QR Intranet sharing, and native chromeless desktop app launch (`open_dashboard`).

---

## Quick Start

### 1. Install via `pip` or Zero-Touch `bootstrap_mcp.py`

```bash
git clone https://github.com/RIAEvangelist/roshi-meta-mcp.git
cd roshi-meta-mcp
pip install -e .
```

### 2. Connect to Any AI Host (Hermes, Antigravity, Claude Code, Codex, VS Code, OpenClaw)

```json
{
  "mcpServers": {
    "roshi-meta-mcp": {
      "command": "python",
      "args": ["/path/to/roshi-meta-mcp/bootstrap_mcp.py"]
    }
  }
}
```

### 3. Standalone CLI & Studio Dashboard

```bash
roshi-meta-cli doctor
roshi-meta-cli import ~/Downloads/meta-export.zip
roshi-meta-cli search "family reunion"
roshi-meta-cli hosting open-dashboard
roshi-meta-cli policy lock
```

---

## License

MIT © [RIAEvangelist (Roshi)](https://github.com/RIAEvangelist)

---

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

The documentation site and local status/intranet UI ([`site/i18n.js`](site/i18n.js), [`meta_mcp/dashboard.py`](meta_mcp/dashboard.py), [`meta_mcp/hosting.py`](meta_mcp/hosting.py), [`meta_mcp/lan_share.py`](meta_mcp/lan_share.py)) provide accessible, localized interfaces:

- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/status announcements, responsive mobile layouts, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `fr`, `de`, `ja`, `ko`, `zh`, `ar` (RTL `dir="rtl"`), `pt`, `hi`.

---

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Meta MCP** (`v0.1.2`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first Facebook, Messenger, and Instagram evidence archive ecosystem:

- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) | **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) | **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) | **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Documentation Site:** [https://riaevangelist.github.io/roshi-meta-mcp/](https://riaevangelist.github.io/roshi-meta-mcp/)

**Licensing:** MIT License; see [LICENSE](LICENSE). Commercial storefront and ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
