"""Roshi's Meta MCP — FastMCP Server (stdio & Streamable HTTP).

Unified 100% local Meta Suite integration covering Facebook, Messenger, Instagram,
Threads, WhatsApp Web, and Meta Business Suite.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_PLATFORMS, __version__
from .config import get_default_config_dir, get_service_root
from .desktop_app import open_dashboard_window
from .graph_api import MetaGraphClient, store_api_credentials
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_meta_export
from .live_browser import MetaBrowserController, get_browser_diagnostics, set_preferred_browser
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import (
    ensure_service_started_via_server_manager,
    get_ecosystem_status,
    register_with_server_manager,
)
from .vault import MetaVault

mcp = FastMCP(
    name=SERVICE_ID,
    instructions=(
        "Roshi's Meta MCP — 100% local unified Meta Suite integration for Facebook, Messenger, "
        "Instagram, Threads, WhatsApp Web, and Meta Business Suite. "
        "Always preview outbound publishing, commenting, replying, or messaging with dry_run=True first, "
        "and confirm exact target, platform, and text with the user before passing dry_run=False, confirm=True. "
        "Never leak tokens, secrets, or session cookies."
    ),
)

_VAULT = MetaVault()
_GRAPH = MetaGraphClient(vault=_VAULT)
_BROWSER = MetaBrowserController(vault=_VAULT)


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


@mcp.tool()
def meta_doctor() -> str:
    """Inspect Roshi's Meta MCP health, storage paths, TWiN's Bridge readiness, vault counts, policy, and Roshi ecosystem status."""
    return _json(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "supported_platforms": list(SUPPORTED_PLATFORMS),
            "storage_root": str(get_service_root()),
            "vault": _VAULT.get_stats(),
            "hosting": get_hosting_status(),
            "browser": get_browser_diagnostics(),
            "ecosystem": get_ecosystem_status(),
            "policy": load_policy().to_dict(),
        }
    )


@mcp.tool()
def list_accounts(platform: str | None = None) -> str:
    """List connected Meta accounts across Facebook, Messenger, Instagram, Threads, WhatsApp, and Meta Business Suite."""
    return _json({"accounts": _VAULT.list_accounts(platform=platform)})


@mcp.tool()
def connect_browser_session(
    platform: str,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> str:
    """Connect to a Meta web platform (facebook, messenger, instagram, threads, whatsapp, business_suite) via TWiN's Bridge first."""
    return _json(
        _BROWSER.connect_platform_session(
            platform,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
    )


@mcp.tool()
def store_meta_api_credentials(
    account_id: str,
    platform: str,
    access_token: str,
    page_id: str = "",
    ig_business_id: str = "",
    threads_user_id: str = "",
    whatsapp_phone_number_id: str = "",
    business_id: str = "",
    display_name: str = "",
    handle: str = "",
) -> str:
    """Encrypt (DPAPI/PBKDF2) and store official Meta Graph / Instagram / Threads / WhatsApp Cloud API credentials locally."""
    return _json(
        store_api_credentials(
            account_id=account_id,
            platform=platform,
            access_token=access_token,
            page_id=page_id,
            ig_business_id=ig_business_id,
            threads_user_id=threads_user_id,
            whatsapp_phone_number_id=whatsapp_phone_number_id,
            business_id=business_id,
            display_name=display_name,
            handle=handle,
            vault=_VAULT,
        )
    )


@mcp.tool()
def verify_meta_api_account(account_id: str) -> str:
    """Verify stored Meta Graph / Instagram / Threads API credentials and discover connected Facebook Pages & IG Business accounts."""
    return _json(_GRAPH.verify_account(account_id))


@mcp.tool()
def sync_meta_platform(
    platform: str,
    mode: str = "browser",
    account_id: str = "",
    limit: int = 25,
    include_insights: bool = True,
) -> str:
    """Sync posts, inbox threads, or insights into the local SHA-256 FTS5 vault via live browser ('browser') or official Graph/Threads API ('graph_api')."""
    if mode.strip().lower() == "graph_api":
        if not account_id:
            raise ValueError("account_id is required for mode='graph_api'.")
        return _json(_GRAPH.sync_graph_account(account_id, limit=limit, include_insights=include_insights))
    return _json(_BROWSER.sync_browser_platform(platform, limit=limit))


@mcp.tool()
def search_meta_vault(
    query: str,
    platform: str | None = None,
    item_type: str | None = None,
    limit: int = 30,
) -> str:
    """Full-text FTS5 search across all locally vaulted Meta messages, posts, Reels, Threads, and comments (policy & redaction enforced)."""
    return _json(
        {
            "query": query,
            "results": _VAULT.search(query, platform=platform, item_type=item_type, limit=limit),
        }
    )


@mcp.tool()
def list_conversations(platform: str | None = None, account_id: str | None = None, limit: int = 50) -> str:
    """List vaulted Messenger, Instagram DM, WhatsApp, and Business Suite inbox threads."""
    return _json({"conversations": _VAULT.list_conversations(platform=platform, account_id=account_id, limit=limit)})


@mcp.tool()
def get_conversation_messages(conversation_id: str, limit: int = 100) -> str:
    """Read messages inside a vaulted Messenger, Instagram DM, or WhatsApp conversation."""
    return _json({"conversation_id": conversation_id, "messages": _VAULT.get_messages(conversation_id, limit=limit)})


@mcp.tool()
def list_posts(
    platform: str | None = None,
    account_id: str | None = None,
    post_type: str | None = None,
    limit: int = 50,
) -> str:
    """List vaulted Facebook posts, Instagram posts/Reels/Stories, and Threads posts."""
    return _json(
        {"posts": _VAULT.list_posts(platform=platform, account_id=account_id, post_type=post_type, limit=limit)}
    )


@mcp.tool()
def list_comments(post_id: str | None = None, platform: str | None = None, limit: int = 100) -> str:
    """List vaulted comments across Facebook, Instagram, and Threads."""
    return _json({"comments": _VAULT.list_comments(post_id=post_id, platform=platform, limit=limit)})


@mcp.tool()
def get_insights_summary(platform: str | None = None, limit: int = 50) -> str:
    """Read Meta Business Suite, Facebook Page, Instagram Professional, and Threads analytics snapshots."""
    return _json({"insights": _VAULT.list_insights(platform=platform, limit=limit)})


@mcp.tool()
def publish_meta_post(
    platform: str,
    body: str,
    account_id: str = "",
    mode: str = "auto",
    media_paths: list[str] | None = None,
    media_url: str = "",
    link: str = "",
    target_url: str = "",
    schedule_at: str = "",
    scheduled_publish_time: int | None = None,
    upload_timeout_sec: int = 300,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Publish or schedule a Meta post/Reel/Thread via TWiN's Bridge live browser ('browser') or official Meta APIs ('graph_api').

    ALWAYS defaults to dry_run=True preview; requires dry_run=False and confirm=True to publish or schedule.
    In mode='auto' (default), uses TWiN's Bridge browser publishing for local media_paths, schedule_at, or
    browser-connected accounts without an official API token, and uses official Graph/Threads API when an
    API-tokenized account_id is supplied without local media_paths.
    """
    eff_mode = (mode or "auto").strip().lower()
    plat = platform.strip().lower()
    use_browser = eff_mode == "browser"
    if eff_mode == "auto":
        if media_paths or schedule_at or target_url or not account_id:
            use_browser = True
        else:
            acct = _VAULT.get_account(account_id)
            use_browser = not bool(acct and acct.get("token_configured"))

    if use_browser:
        return _json(
            _BROWSER.publish_browser_post(
                platform=plat,
                body=body,
                media_paths=media_paths,
                link=link,
                target_url=target_url,
                schedule_at=schedule_at,
                upload_timeout_sec=upload_timeout_sec,
                dry_run=dry_run,
                confirm=confirm,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
            )
        )
    return _json(
        _GRAPH.publish_post(
            platform=plat,
            account_id=account_id,
            body=body,
            media_url=media_url,
            link=link,
            scheduled_publish_time=scheduled_publish_time,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def reply_to_meta_comment(
    platform: str,
    account_id: str,
    target_id: str,
    message: str,
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Reply to a Facebook, Instagram, or Threads comment via API. ALWAYS defaults to dry_run=True preview; requires dry_run=False and confirm=True."""
    return _json(
        _GRAPH.reply_to_comment(
            platform=platform,
            account_id=account_id,
            target_id=target_id,
            message=message,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def send_meta_message(
    platform: str,
    recipient_or_thread: str,
    body: str,
    mode: str = "browser",
    account_id: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Send a Messenger, Instagram DM, or WhatsApp message (browser or WhatsApp Cloud API). ALWAYS defaults to dry_run=True preview; requires dry_run=False and confirm=True."""
    if mode.strip().lower() == "whatsapp_cloud" or (platform.strip().lower() == "whatsapp" and account_id):
        return _json(
            _GRAPH.send_whatsapp_cloud_message(
                account_id=account_id,
                to_phone=recipient_or_thread,
                body=body,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _BROWSER.send_browser_message(
            platform=platform,
            recipient_or_thread=recipient_or_thread,
            body=body,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def manage_drafts(
    action: str = "list",
    platform: str | None = None,
    draft_id: str | None = None,
    kind: str = "post",
    body: str = "",
    target_label: str = "",
    scheduled_for: str = "",
) -> str:
    """Manage local staged drafts (action='list' | 'save' | 'delete')."""
    act = action.strip().lower()
    if act == "save":
        return _json(
            {
                "draft": _VAULT.save_draft(
                    platform=platform or "facebook",
                    kind=kind,
                    body=body,
                    target_label=target_label,
                    scheduled_for=scheduled_for,
                    draft_id=draft_id,
                )
            }
        )
    if act == "delete":
        if not draft_id:
            raise ValueError("draft_id is required for action='delete'.")
        return _json({"deleted": _VAULT.delete_draft(draft_id), "draft_id": draft_id})
    return _json({"drafts": _VAULT.list_drafts(platform=platform)})


@mcp.tool()
def import_meta_data_export(
    source_path: str,
    platform_hint: str | None = None,
    account_id: str = "",
) -> str:
    """Import an offline Meta 'Download Your Information' ZIP/folder/JSON or WhatsApp .txt export into the local SHA-256 FTS5 vault (auto-fixes mojibake)."""
    return _json(import_meta_export(_VAULT, source_path, platform_hint=platform_hint, account_id=account_id))


@mcp.tool()
def export_meta_archive(platform: str | None = None, label: str = "meta-archive") -> str:
    """Export a SHA-256 verified archive bundle (JSON, CSV, Markdown + manifest.json) to `<TWiN/Roshi-MCP>/meta/exports/`."""
    return _json(_VAULT.export_archive_bundle(platform=platform, label=label))


@mcp.tool()
def manage_watch_rules(
    action: str = "list",
    rule_id: str | None = None,
    name: str = "",
    platform: str = "all",
    keyword: str = "",
    sender_filter: str = "",
    enabled: bool = True,
    account_id: str = "",
    cadence: bool | dict[str, Any] = False,
    auto_star: bool = False,
    conversation_id: str = "",
    limit: int = 50,
    force: bool = False,
) -> str:
    """Manage local watch rules for Meta messages/posts (action='list' | 'add' | 'toggle' | 'delete' | 'delta_probe')."""
    act = action.strip().lower()
    if act == "add":
        return _json(
            {
                "rule": _VAULT.add_watch_rule(
                    name=name or f"Watch {keyword or sender_filter}",
                    platform=platform,
                    keyword=keyword,
                    sender_filter=sender_filter,
                    account_id=account_id,
                    cadence=cadence,
                    auto_star=auto_star,
                    conversation_id=conversation_id or None,
                )
            }
        )
    if act == "toggle" and rule_id:
        return _json({"updated": _VAULT.toggle_watch_rule(rule_id, enabled), "rule_id": rule_id})
    if act == "delete" and rule_id:
        return _json({"deleted": _VAULT.delete_watch_rule(rule_id), "rule_id": rule_id})
    if act == "delta_probe":
        return _json(
            _VAULT.delta_probe_vault(
                account_id=account_id or None,
                platform=platform if platform and platform != "all" else None,
                limit=limit,
                force=force,
            )
        )
    return _json({"rules": _VAULT.list_watch_rules()})


@mcp.tool()
def manage_privacy_policy(
    action: str = "get",
    read_only_mode: bool | None = None,
    allowed_platforms: list[str] | None = None,
    add_ignored_contact: str = "",
    add_ignored_group: str = "",
    add_ignored_keyword: str = "",
) -> str:
    """Inspect or tighten the local Meta privacy & safety policy (cannot weaken a CLI-locked policy)."""
    pol = load_policy()
    if action.strip().lower() == "update":
        if read_only_mode is not None:
            pol.read_only_mode = bool(read_only_mode)
        if allowed_platforms is not None:
            pol.allowed_platforms = [str(p) for p in allowed_platforms]
        if add_ignored_contact and add_ignored_contact not in pol.ignored_contacts:
            pol.ignored_contacts.append(add_ignored_contact)
        if add_ignored_group and add_ignored_group not in pol.ignored_groups:
            pol.ignored_groups.append(add_ignored_group)
        if add_ignored_keyword and add_ignored_keyword not in pol.ignored_keywords:
            pol.ignored_keywords.append(add_ignored_keyword)
        pol = save_policy(pol, from_cli=False)
    return _json(pol.to_dict())


@mcp.tool()
def manage_hosting(action: str = "status", require_auth: bool = True, port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Manage Local-Only vs opt-in Intranet (LAN) hosting for Roshi's Meta Studio (action='status'|'enable_intranet'|'disable_intranet'|'rotate_token'|'start')."""
    act = action.strip().lower()
    if act == "enable_intranet":
        return _json(enable_intranet(require_auth=require_auth, port=port))
    if act == "disable_intranet":
        return _json(disable_intranet(port=port))
    if act == "rotate_token":
        return _json(rotate_token(port=port))
    if act == "start":
        return _json(ensure_service_started_via_server_manager(port=port))
    return _json(get_hosting_status(port=port))


@mcp.tool()
def open_dashboard(url_path: str = "/", port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Start Roshi's Meta Studio daemon (via Server Manager when online) and open `https://roshi.meta.local/` in a chromeless desktop app window."""
    return _json(open_dashboard_window(port=port, url_path=url_path))


def main() -> None:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    register_with_server_manager(port=DEFAULT_DASHBOARD_PORT, expected_exposure="local_only")
    if "--http" in sys.argv:
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
