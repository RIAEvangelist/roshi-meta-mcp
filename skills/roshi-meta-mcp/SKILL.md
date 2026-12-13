---
name: roshi-meta-mcp
description: >-
  100% local unified Meta Suite MCP covering Facebook, Messenger, Instagram, Threads,
  WhatsApp Web, and Meta Business Suite — with TWiN's Bridge live sessions, DPAPI-encrypted
  Graph/Threads/WhatsApp Cloud APIs, offline Meta Data Export (ZIP/JSON/WhatsApp TXT) importer,
  SHA-256 SQLite FTS5 vault, watch rules, and dry-run-safe Studio dashboard (`https://roshi.meta.local/`).
  Use when connecting, syncing, searching, archiving, analyzing, drafting, or safely publishing/messaging
  across Facebook, Messenger, Instagram, Threads, WhatsApp, or Meta Business Suite.
---

# Roshi's Meta MCP

Roshi's Meta MCP connects **Antigravity, Hermes, OpenClaw, Claude Code, Codex, VS Code / Copilot, and local CLI scripts** to the entire Meta ecosystem while keeping 100% of your data, tokens, and SHA-256 archives strictly on hardware you control.

## Supported Platforms
- **Facebook** (`facebook`) — Timeline, Pages, Groups, Posts, Comments, Page Insights
- **Messenger** (`messenger`) — Live inbox sync, FTS5 search, dry-run-gated DMs
- **Instagram** (`instagram`) — Posts, Reels, Stories, Comments, DMs, Creator/Business Insights & 2-step API publishing
- **Threads** (`threads`) — Profile, Threads & Replies sync, Insights, 2-step Threads API publishing
- **WhatsApp Web & Cloud API** (`whatsapp`) — Live Web sync, exported `.txt` chat import, dry-run-gated messaging
- **Meta Business Suite** (`business_suite`) — Cross-page analytics, ad/insights snapshots, unified publishing workflows

## Core Workflows
1. **Health & Diagnostics**: Call `meta_doctor()` to inspect TWiN's Bridge readiness, vault counts, policy, and Roshi ecosystem status.
2. **Connect via TWiN's Bridge First**: Call `connect_browser_session(platform="facebook"|"instagram"|"messenger"|"threads"|"whatsapp"|"business_suite")` — uses TWiN's Bridge MV3 with zero CDP prompts.
3. **Optional Official Graph / Threads / WhatsApp API**: Call `store_meta_api_credentials(...)` (DPAPI/PBKDF2 encrypted locally) and `verify_meta_api_account(account_id=...)`.
4. **Sync & Import**: Call `sync_meta_platform(...)` for live updates or `import_meta_data_export(source_path=...)` to ingest Meta Download-Your-Information ZIPs/folders/JSON or WhatsApp `.txt` exports (with automatic mojibake repair).
5. **Search & Export**: Call `search_meta_vault(query=...)` for FTS5 search across all 6 platforms or `export_meta_archive(...)` for a SHA-256 verified JSON/CSV/Markdown bundle.
6. **Dry-Run-Gated Publishing & Messaging**: Always call `publish_meta_post`, `reply_to_meta_comment`, or `send_meta_message` with `dry_run=True` first to stage a preview draft, confirm exact target/text with the user, and only then pass `dry_run=False, confirm=True`.
7. **Studio Dashboard**: Call `open_dashboard()` to open `https://roshi.meta.local/` in a chromeless desktop app window (with resizable/collapsible rails, Theater & Fullscreen modes, and opt-in Intranet QR sharing via `manage_hosting`).
