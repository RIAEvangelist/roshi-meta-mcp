"""Live Browser Controller for all 6 Meta web surfaces — TWiN's Bridge MV3 first, Live CDP fallback.

Follows Roshi's `roshi-google-web-signin.md` & `mcp-auth-attention.md` standards:
  1. Always tries **TWiN's Bridge MV3 extension** (`ensure_twin_bridge_session(..., raise_if_installed=True)`)
     first so there are ZERO "Allow remote debugging?" prompts and ZERO Chrome freezes.
  2. Falls back to live Chrome / Edge CDP (`DevToolsActivePort`) only when TWiN's Bridge is not
     installed for the target profile, with anti-freeze idle auto-detach (`ROSHI_CDP_IDLE_DETACH_SEC`).
  3. Injects the Roshi "Under Agent Control" Shadow DOM gold/cyan perimeter frame, floating badge,
     and tab title indicator while driving a tab, and restores everything cleanly on release.
  4. Never collects passwords or bypasses 2FA/CAPTCHAs — reports honest `needs_user_login` status.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from . import PLATFORM_META, SERVICE_ID, SERVICE_NAME, SUPPORTED_PLATFORMS
from .browser_profiles import (
    discover_browser_profiles,
    find_browser_executable,
    resolve_profile_for_account,
)
from .config import ensure_private_dir, get_default_config_dir, get_shared_dir
from .policy import MetaPolicy, load_policy
from .roshi_ecosystem import notify_speech
from .twin_bridge_client import (
    TwinBridgeClient,
    TwinBridgeInstalledButUnavailableError,
    ensure_twin_bridge_session,
    get_twin_bridge_status,
)
from .vault import MetaVault

AUTH_PREFS_FILENAME = "auth_preferences.json"

_PLATFORM_MATCH_PREFIXES: dict[str, list[str]] = {
    "facebook": ["https://www.facebook.com/", "https://m.facebook.com/", "https://facebook.com/"],
    "messenger": ["https://www.messenger.com/", "https://messenger.com/"],
    "instagram": ["https://www.instagram.com/", "https://instagram.com/"],
    "threads": ["https://www.threads.net/", "https://www.threads.com/", "https://threads.net/"],
    "whatsapp": ["https://web.whatsapp.com/"],
    "business_suite": ["https://business.facebook.com/"],
}

_LOGIN_URL_HINTS = ("/login", "/accounts/login", "/checkpoint", "/two_step_verification", "/recover")


def get_preferred_browser(config_dir: Path | None = None) -> dict[str, Any]:
    for base in (Path(config_dir or get_default_config_dir()), get_shared_dir()):
        p = base / AUTH_PREFS_FILENAME
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    return raw
            except Exception:
                pass
    return {"preferred_browser": "chrome", "profile_directory": ""}


def set_preferred_browser(
    browser_id: str,
    *,
    profile_directory: str = "",
    config_dir: Path | None = None,
) -> dict[str, Any]:
    data = get_preferred_browser(config_dir)
    data["preferred_browser"] = str(browser_id or "chrome").strip().lower()
    if profile_directory:
        data["profile_directory"] = profile_directory
    path = ensure_private_dir(Path(config_dir or get_default_config_dir())) / AUTH_PREFS_FILENAME
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def get_browser_diagnostics(
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    prefs = get_preferred_browser(config_dir)
    eff_browser = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
    eff_profile = (profile_directory or prefs.get("profile_directory") or "").strip()
    browsers = [
        {"id": bid, "name": label, "installed": bool(find_browser_executable(bid))}
        for bid, label in (("chrome", "Google Chrome"), ("edge", "Microsoft Edge"), ("brave", "Brave"), ("chromium", "Chromium"))
        if find_browser_executable(bid)
    ] or [{"id": "chrome", "name": "Google Chrome", "installed": False}]
    profiles = discover_browser_profiles(eff_browser)
    bridge = get_twin_bridge_status(
        browser_id=eff_browser,
        profile_directory=eff_profile or None,
        mcp_id=SERVICE_ID,
    )
    return {
        "preferred_browser": eff_browser,
        "preferred_profile": eff_profile,
        "installed_browsers": browsers,
        "profiles": profiles,
        "twin_bridge": {
            "server_manager_online": bool(bridge.get("server_manager_online")),
            "extension_installed": bool(bridge.get("extension_installed")),
            "connected": bool(bridge.get("connected")),
            "active_session_count": int(bridge.get("active_session_count") or 0),
        },
        "cdp_idle_detach_sec": int(os.environ.get("ROSHI_CDP_IDLE_DETACH_SEC") or 20),
    }


class MetaBrowserController:
    """Live browser session manager for Facebook, Messenger, Instagram, Threads, WhatsApp Web & Business Suite."""

    def __init__(
        self,
        *,
        vault: MetaVault | None = None,
        config_dir: Path | None = None,
        policy: MetaPolicy | None = None,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or MetaVault(config_dir=config_dir)
        self._policy_override = policy

    def _policy(self) -> MetaPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _resolve_target(
        self,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> tuple[str, str]:
        prefs = get_preferred_browser(self.config_dir)
        bid = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
        pdir = (profile_directory or prefs.get("profile_directory") or "").strip()
        if not pdir and account_hint:
            resolved = resolve_profile_for_account(browser_id=bid, account_hint=account_hint, mcp_id=SERVICE_ID)
            if isinstance(resolved, dict) and resolved.get("profile_directory"):
                pdir = str(resolved["profile_directory"])
            elif isinstance(resolved, str) and resolved:
                pdir = resolved
        return bid, pdir

    def _open_bridge_page(
        self,
        platform: str,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        status_text: str = "Syncing…",
        activate: bool = False,
    ) -> tuple[TwinBridgeClient, Any, dict[str, Any]]:
        plat = platform.strip().lower()
        if plat not in SUPPORTED_PLATFORMS:
            raise ValueError(f"Unsupported platform {platform!r}")
        url = PLATFORM_META[plat]["web_url"]
        bid, pdir = self._resolve_target(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        session = ensure_twin_bridge_session(
            url,
            browser_id=bid,
            profile_directory=pdir or None,
            account_hint=account_hint,
            mcp_id=SERVICE_ID,
            wait_seconds=18.0,
            wake_if_closed=True,
            raise_if_installed=True,
        )
        if session is None:
            raise RuntimeError(
                f"TWiN's Bridge is not active for {bid} ({pdir or 'Default'}). "
                "Install/enable TWiN's Bridge or open your browser signed into Meta."
            )
        client = TwinBridgeClient(
            mcp_id=SERVICE_ID,
            session_id=str(session.get("session_id") or ""),
            browser_id=bid,
            profile_directory=pdir,
            account_hint=account_hint or "",
        )
        _ctx, page, _opened = client.open_context_and_page(
            url,
            match_prefixes=_PLATFORM_MATCH_PREFIXES.get(plat),
            activate=activate,
            service_name=f"{SERVICE_NAME} · {PLATFORM_META[plat]['label']}",
            status_text=status_text,
        )
        return client, page, session

    def connect_platform_session(
        self,
        platform: str,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        activate_tab: bool = True,
    ) -> dict[str, Any]:
        """Connect to a Meta platform via TWiN's Bridge (first) and inspect sign-in readiness."""
        plat = platform.strip().lower()
        pol = self._policy()
        pol.assert_platform_allowed(plat)
        bid, pdir = self._resolve_target(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        try:
            client, page, session = self._open_bridge_page(
                plat,
                browser_id=bid,
                profile_directory=pdir,
                account_hint=account_hint,
                status_text="Checking Session…",
                activate=activate_tab,
            )
        except TwinBridgeInstalledButUnavailableError as exc:
            notify_speech(
                f"Roshi, Meta MCP needs {bid} open with TWiN's Bridge active to connect {PLATFORM_META[plat]['label']}.",
                priority="high",
            )
            return {
                "status": "needs_bridge_attention",
                "platform": plat,
                "browser": bid,
                "profile_directory": pdir,
                "error": str(exc),
            }
        except Exception as exc:
            return {
                "status": "browser_unavailable",
                "platform": plat,
                "browser": bid,
                "profile_directory": pdir,
                "error": str(exc),
                "web_url": PLATFORM_META[plat]["web_url"],
            }

        cur_url = page.url
        needs_login = any(hint in cur_url.lower() for hint in _LOGIN_URL_HINTS)
        if plat == "whatsapp":
            try:
                has_qr = bool(page.evaluate("() => !!document.querySelector('canvas[aria-label*=\"Scan\"], [data-ref]')"))
                if has_qr:
                    needs_login = True
            except Exception:
                pass

        if needs_login:
            notify_speech(
                f"Roshi, {PLATFORM_META[plat]['label']} needs you to sign in inside {bid}.",
                priority="high",
            )
            return {
                "status": "needs_user_login",
                "platform": plat,
                "browser": bid,
                "profile_directory": pdir,
                "current_url": cur_url,
                "message": f"Please finish signing into {PLATFORM_META[plat]['label']} in your open {bid} window, then retry.",
            }

        profile_name = str(session.get("profile_email") or session.get("profile_name") or pdir or "default")
        account = self.vault.upsert_account(
            platform=plat,
            handle=profile_name,
            display_name=f"{PLATFORM_META[plat]['label']} ({profile_name})",
            connection_mode="twin_bridge",
            profile_directory=pdir,
            browser_id=bid,
            status="connected",
            metadata={"last_url": cur_url},
        )
        return {
            "status": "connected",
            "connection_mode": "twin_bridge",
            "platform": plat,
            "account": account,
            "current_url": cur_url,
        }

    def sync_browser_platform(
        self,
        platform: str,
        *,
        limit: int = 25,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        """Extract visible posts or conversation threads from an authenticated live Meta tab into MetaVault."""
        plat = platform.strip().lower()
        pol = self._policy()
        pol.assert_platform_allowed(plat)
        try:
            _client, page, session = self._open_bridge_page(
                plat,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text=f"Syncing {PLATFORM_META[plat]['label']}…",
                activate=False,
            )
        except Exception as exc:
            return {"status": "sync_unavailable", "platform": plat, "error": str(exc)}

        cur_url = page.url
        if any(hint in cur_url.lower() for hint in _LOGIN_URL_HINTS):
            return {
                "status": "needs_user_login",
                "platform": plat,
                "current_url": cur_url,
                "message": f"Sign into {PLATFORM_META[plat]['label']} in your browser first.",
            }

        account_id = f"{plat}:{str(session.get('profile_directory') or 'default').lower().replace(' ', '_')}"
        self.vault.upsert_account(
            account_id=account_id,
            platform=plat,
            display_name=f"{PLATFORM_META[plat]['label']} (Live Browser)",
            connection_mode="twin_bridge",
            profile_directory=str(session.get("profile_directory") or ""),
            browser_id=str(session.get("browser") or "chrome"),
            status="connected",
        )

        # Safe DOM extraction (read-only) tailored per Meta surface
        js_extract = """
        (arg) => {
          const plat = arg.platform;
          const lim = arg.limit || 25;
          const items = [];
          if (plat === 'messenger' || plat === 'whatsapp' || plat === 'business_suite') {
            const rows = document.querySelectorAll('[role="row"], [role="listitem"], a[href*="/t/"], a[href*="/direct/t/"]');
            for (const el of rows) {
              const txt = (el.innerText || '').trim();
              if (!txt || txt.length < 2) continue;
              const lines = txt.split(/\\n+/).map(s => s.trim()).filter(Boolean);
              items.push({
                kind: 'conversation',
                title: lines[0] || 'Conversation',
                snippet: lines.slice(1, 3).join(' · '),
                href: el.getAttribute('href') || ''
              });
              if (items.length >= lim) break;
            }
          } else {
            const arts = document.querySelectorAll('article, [role="article"], [data-pressable-container="true"]');
            for (const el of arts) {
              const txt = (el.innerText || '').trim();
              if (!txt || txt.length < 6) continue;
              const lines = txt.split(/\\n+/).map(s => s.trim()).filter(Boolean);
              const linkEl = el.querySelector('a[href*="/posts/"], a[href*="/p/"], a[href*="/reel/"], a[href*="/post/"]');
              items.push({
                kind: 'post',
                author: lines[0] || plat,
                body: lines.slice(0, 8).join('\\n').slice(0, 1200),
                permalink: linkEl ? linkEl.href : ''
              });
              if (items.length >= lim) break;
            }
          }
          return { url: location.href, title: document.title, count: items.length, items };
        }
        """
        extracted = page.evaluate(js_extract, {"platform": plat, "limit": int(limit)}) or {}
        synced = {"conversations": 0, "posts": 0}
        for item in extracted.get("items") or []:
            if item.get("kind") == "conversation":
                self.vault.upsert_conversation(
                    platform=plat,
                    account_id=account_id,
                    external_thread_id=str(item.get("href") or "")[:96],
                    title=str(item.get("title") or "Thread")[:160],
                    last_snippet=str(item.get("snippet") or "")[:240],
                )
                synced["conversations"] += 1
            else:
                self.vault.upsert_post(
                    platform=plat,
                    account_id=account_id,
                    author_name=str(item.get("author") or "")[:120],
                    body=str(item.get("body") or ""),
                    permalink=str(item.get("permalink") or ""),
                    source="live_browser",
                )
                synced["posts"] += 1

        self.vault.mark_account_synced(account_id)
        self.vault.record_audit(
            action="sync_browser_platform",
            platform=plat,
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Synced {synced} from {plat} via TWiN's Bridge",
            details=synced,
        )
        return {
            "status": "synced",
            "connection_mode": "twin_bridge",
            "platform": plat,
            "account_id": account_id,
            "synced": synced,
            "page_title": extracted.get("title", ""),
        }

    def send_browser_message(
        self,
        *,
        platform: str,
        recipient_or_thread: str,
        body: str,
        dry_run: bool = True,
        confirm: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
    ) -> dict[str, Any]:
        """Dry-run-gated live browser message helper for Messenger, Instagram DMs, or WhatsApp Web."""
        plat = platform.strip().lower()
        if plat not in ("messenger", "instagram", "whatsapp"):
            raise ValueError("Browser DM sending supports 'messenger', 'instagram', or 'whatsapp'.")
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_browser_message",
            platform=plat,
            dry_run=dry_run,
            confirm=confirm,
            contact=recipient_or_thread,
            thread_id=recipient_or_thread,
        )
        if dry_run:
            draft = self.vault.save_draft(
                platform=plat,
                kind="message",
                target_id=recipient_or_thread,
                target_label=recipient_or_thread,
                body=body,
                status="previewed",
            )
            self.vault.record_audit(
                action="send_browser_message",
                platform=plat,
                dry_run=True,
                status="preview",
                summary=f"Dry-run preview staged for {plat} -> {recipient_or_thread}",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": {"platform": plat, "recipient": recipient_or_thread, "body": body},
                "instruction": "Confirm exact platform, recipient, and message text, then re-call with dry_run=False, confirm=True.",
            }

        target_url = PLATFORM_META[plat]["web_url"]
        if plat == "instagram":
            target_url = "https://www.instagram.com/direct/inbox/"
        _client, page, _session = self._open_bridge_page(
            plat,
            browser_id=browser_id,
            profile_directory=profile_directory,
            status_text=f"Sending message on {PLATFORM_META[plat]['label']}…",
            activate=True,
        )
        if recipient_or_thread.startswith("http"):
            page.goto(recipient_or_thread)
        elif plat == "instagram" and "/direct/" not in page.url:
            page.goto(target_url)

        composer_selectors = (
            'div[role="textbox"][contenteditable="true"]',
            'div[contenteditable="true"][data-tab="10"]',
            'textarea[placeholder*="Message"]',
        )
        sent = False
        for sel in composer_selectors:
            loc = page.locator(sel).last
            if loc.count() > 0:
                loc.click()
                loc.fill(body)
                page.keyboard.press("Enter")
                sent = True
                break
        if not sent:
            return {
                "status": "composer_not_found",
                "platform": plat,
                "message": "Opened the chat tab, but could not locate an active message composer. Select the target thread in Chrome and retry.",
            }

        self.vault.record_audit(
            action="send_browser_message",
            platform=plat,
            dry_run=False,
            status="sent",
            summary=f"Sent live browser message on {plat} to {recipient_or_thread}",
        )
        return {
            "status": "sent",
            "platform": plat,
            "recipient": recipient_or_thread,
            "connection_mode": "twin_bridge",
        }
