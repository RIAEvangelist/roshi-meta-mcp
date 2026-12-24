"""Standalone CLI for Roshi's Meta MCP (`roshi-meta-cli`).

Supports Hermes, OpenClaw, scripts, headless automations, hosting control, and CLI-locked
privacy policy management (`policy lock` / `policy unlock`).
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_PLATFORMS, __version__
from .dashboard import serve_dashboard
from .desktop_app import open_dashboard_window
from .graph_api import MetaGraphClient, store_api_credentials
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_meta_export
from .live_browser import MetaBrowserController, get_browser_diagnostics
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import MetaVault


def _out(data: Any) -> int:
    print(json.dumps(data, indent=2, default=str))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="roshi-meta-cli", description=f"{SERVICE_NAME} v{__version__} CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Show system, vault, browser, and Roshi ecosystem diagnostics")
    sub.add_parser("accounts", help="List connected Meta accounts")

    p_search = sub.add_parser("search", help="Full-text FTS5 search across the local Meta vault")
    p_search.add_argument("query", help="Search query")
    p_search.add_argument("--platform", choices=list(SUPPORTED_PLATFORMS), default=None)
    p_search.add_argument("--type", dest="item_type", default=None)
    p_search.add_argument("--limit", type=int, default=30)

    p_sync = sub.add_parser("sync", help="Sync a Meta platform into the local vault")
    p_sync.add_argument("platform", choices=list(SUPPORTED_PLATFORMS))
    p_sync.add_argument("--mode", choices=["browser", "graph_api"], default="browser")
    p_sync.add_argument("--account-id", default="")
    p_sync.add_argument("--limit", type=int, default=25)

    p_pub = sub.add_parser("publish", help="Dry-run-gated live browser post publishing & native scheduling (Facebook & Threads)")
    p_pub.add_argument("platform", choices=["facebook", "threads"])
    p_pub.add_argument("--body", default="", help="Post text body")
    p_pub.add_argument("--body-file", default="", help="Read post text body from a UTF-8 file")
    p_pub.add_argument("--media", action="append", default=[], help="Local image or video path (repeatable)")
    p_pub.add_argument("--link", default="", help="Optional URL appended if not already in body")
    p_pub.add_argument("--target-url", default="", help="Optional composer/Page URL override")
    p_pub.add_argument("--schedule-at", default="", help="Optional schedule time (ISO-8601 or 'YYYY-MM-DD HH:MM')")
    p_pub.add_argument("--profile", default="", help="Browser profile directory (e.g. 'Default')")
    p_pub.add_argument("--account-hint", default="", help="Email/account hint for TWiN's Bridge profile resolution")
    p_pub.add_argument("--timeout", type=int, default=300, help="Video upload timeout in seconds")
    p_pub.add_argument("--confirm", action="store_true", help="Execute live publish/schedule (omit for dry-run preview)")

    p_imp = sub.add_parser("import", help="Import an offline Meta export ZIP/folder/JSON or WhatsApp TXT")
    p_imp.add_argument("source_path")
    p_imp.add_argument("--platform", default=None)
    p_imp.add_argument("--account-id", default="")

    p_exp = sub.add_parser("export", help="Export a SHA-256 verified archive bundle")
    p_exp.add_argument("--platform", choices=list(SUPPORTED_PLATFORMS), default=None)
    p_exp.add_argument("--label", default="meta-archive")

    p_watch = sub.add_parser("watch", help="List watch rules or run a cheap read-only SHA-256 delta probe")
    p_watch.add_argument("action", choices=["list", "probe"], default="list", nargs="?")
    p_watch.add_argument("--account-id", default="")
    p_watch.add_argument("--platform", default="")
    p_watch.add_argument("--limit", type=int, default=50)
    p_watch.add_argument("--force", action="store_true")

    p_pol = sub.add_parser("policy", help="Inspect or lock/unlock the local Meta privacy policy")
    p_pol.add_argument("action", choices=["show", "lock", "unlock", "read-only-on", "read-only-off"])

    p_host = sub.add_parser("hosting", help="Manage Local-Only / Intranet hosting and Studio dashboard")
    p_host.add_argument(
        "action",
        choices=["status", "start", "enable-intranet", "disable-intranet", "rotate-token", "open-dashboard", "register"],
    )
    p_host.add_argument("--port", type=int, default=DEFAULT_DASHBOARD_PORT)

    return p


def main(argv: list[str] | None = None) -> int:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    args = build_parser().parse_args(argv)
    vault = MetaVault()

    if args.cmd == "doctor":
        return _out(
            {
                "service_id": SERVICE_ID,
                "version": __version__,
                "canonical_url": f"{CANONICAL_URL}/",
                "vault": vault.get_stats(),
                "hosting": get_hosting_status(),
                "browser": get_browser_diagnostics(),
                "ecosystem": get_ecosystem_status(),
                "policy": load_policy().to_dict(),
            }
        )

    if args.cmd == "accounts":
        return _out({"accounts": vault.list_accounts()})

    if args.cmd == "search":
        return _out({"results": vault.search(args.query, platform=args.platform, item_type=args.item_type, limit=args.limit)})

    if args.cmd == "sync":
        if args.mode == "graph_api":
            return _out(MetaGraphClient(vault=vault).sync_graph_account(args.account_id, limit=args.limit))
        return _out(MetaBrowserController(vault=vault).sync_browser_platform(args.platform, limit=args.limit))

    if args.cmd == "publish":
        from pathlib import Path

        body_text = args.body
        if args.body_file:
            body_text = Path(args.body_file).read_text(encoding="utf-8")
        return _out(
            MetaBrowserController(vault=vault).publish_browser_post(
                platform=args.platform,
                body=body_text,
                media_paths=args.media or None,
                link=args.link,
                target_url=args.target_url,
                schedule_at=args.schedule_at,
                upload_timeout_sec=args.timeout,
                dry_run=not bool(args.confirm),
                confirm=bool(args.confirm),
                profile_directory=args.profile or None,
                account_hint=args.account_hint or None,
            )
        )

    if args.cmd == "import":
        return _out(import_meta_export(vault, args.source_path, platform_hint=args.platform, account_id=args.account_id))

    if args.cmd == "export":
        return _out(vault.export_archive_bundle(platform=args.platform, label=args.label))

    if args.cmd == "watch":
        if args.action == "probe":
            return _out(
                vault.delta_probe_vault(
                    account_id=args.account_id or None,
                    platform=args.platform or None,
                    limit=args.limit,
                    force=bool(args.force),
                )
            )
        return _out({"rules": vault.list_watch_rules()})

    if args.cmd == "policy":
        pol = load_policy()
        if args.action == "lock":
            pol.locked = True
            pol = save_policy(pol, from_cli=True)
        elif args.action == "unlock":
            pol.locked = False
            pol = save_policy(pol, from_cli=True)
        elif args.action == "read-only-on":
            pol.read_only_mode = True
            pol = save_policy(pol, from_cli=True)
        elif args.action == "read-only-off":
            pol.read_only_mode = False
            pol = save_policy(pol, from_cli=True)
        return _out(pol.to_dict())

    if args.cmd == "hosting":
        if args.action == "status":
            return _out(get_hosting_status(port=args.port))
        if args.action == "enable-intranet":
            return _out(enable_intranet(port=args.port))
        if args.action == "disable-intranet":
            return _out(disable_intranet(port=args.port))
        if args.action == "rotate-token":
            return _out(rotate_token(port=args.port))
        if args.action == "register":
            return _out(register_with_server_manager(port=args.port))
        if args.action == "open-dashboard":
            return _out(open_dashboard_window(port=args.port))
        if args.action == "start":
            serve_dashboard(port=args.port, blocking=True)
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
