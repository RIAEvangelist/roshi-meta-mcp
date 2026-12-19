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

from datetime import datetime, timedelta, timezone
import html
import json
import os
from pathlib import Path
import time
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

_IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".heif")
_VIDEO_EXTS = (".mp4", ".mov", ".m4v", ".mkv", ".webm", ".avi")


def parse_schedule_datetime(value: str, *, min_lead_minutes: int = 20) -> dict[str, Any]:
    """Parse an ISO-8601 or `YYYY-MM-DD HH:MM` schedule timestamp into local + UTC metadata."""
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("schedule_at cannot be empty.")
    local_tz = datetime.now().astimezone().tzinfo or timezone.utc
    iso_candidate = raw.replace("Z", "+00:00")
    dt: datetime | None = None
    try:
        dt = datetime.fromisoformat(iso_candidate)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %I:%M %p", "%m/%d/%Y %H:%M", "%m/%d/%Y %I:%M %p"):
            try:
                dt = datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        raise ValueError(
            f"Could not parse schedule_at={value!r}. Use ISO-8601 (e.g. '2026-12-18T10:00:00-06:00') "
            "or 'YYYY-MM-DD HH:MM'."
        )
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=local_tz)
    dt_local = dt.astimezone(local_tz)
    dt_utc = dt.astimezone(timezone.utc)
    now_utc = datetime.now(timezone.utc)
    if dt_utc < now_utc + timedelta(minutes=min_lead_minutes):
        raise ValueError(
            f"schedule_at={dt_local.isoformat()} must be at least {min_lead_minutes} minutes in the future "
            "(Facebook native scheduling requires >= 20 minutes lead time)."
        )
    month_abbr = dt_local.strftime("%b")
    fb_date = f"{month_abbr} {dt_local.day}, {dt_local.year}"
    hour12 = dt_local.hour % 12 or 12
    ampm = "AM" if dt_local.hour < 12 else "PM"
    fb_time = f"{hour12}:{dt_local.minute:02d} {ampm}"
    return {
        "iso_local": dt_local.isoformat(),
        "iso_utc": dt_utc.isoformat(),
        "unix_ts": int(dt_utc.timestamp()),
        "fb_date": fb_date,
        "fb_time": fb_time,
        "tz_name": dt_local.tzname() or "",
    }


def validate_media_paths(media_paths: list[str] | None) -> list[dict[str, Any]]:
    """Resolve and validate local photo/video paths before browser upload."""
    results: list[dict[str, Any]] = []
    for raw in media_paths or []:
        s = str(raw or "").strip()
        if not s:
            continue
        p = Path(s).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Media file not found: {p}")
        ext = p.suffix.lower()
        if ext not in _IMAGE_EXTS + _VIDEO_EXTS:
            raise ValueError(f"Unsupported media file type {ext!r} for {p.name}")
        size_mb = round(p.stat().st_size / (1024 * 1024), 2)
        if size_mb > 4096.0:
            raise ValueError(f"Media file {p.name} is {size_mb} MB, exceeding 4096 MB limit.")
        results.append(
            {
                "path": str(p),
                "name": p.name,
                "kind": "video" if ext in _VIDEO_EXTS else "image",
                "size_mb": size_mb,
            }
        )
    return results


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
        activate_tab: bool = False,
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
        activate_tab: bool = False,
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
            activate=bool(activate_tab),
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

    # ── Live Browser Post Publishing & Native Scheduling (Facebook & Threads) ──

    @staticmethod
    def _normalize_composer_text(text: str) -> str:
        return str(text or "").replace("\r\n", "\n").replace("\r", "\n")

    @staticmethod
    def _build_lexical_paste_html(text: str) -> str:
        """Build clean HTML paragraphs (`<p>` / `<p><br></p>`) so Lexical preserves blank lines and bullets."""
        normalized = MetaBrowserController._normalize_composer_text(text).strip("\n")
        if not normalized:
            return ""
        parts: list[str] = []
        for line in normalized.split("\n"):
            if line:
                parts.append(f"<p>{html.escape(line)}</p>")
            else:
                parts.append("<p><br></p>")
        return "".join(parts)

    @staticmethod
    def _is_lexical_fill_valid(snapshot: dict[str, Any] | int | None, expected_text: str) -> bool:
        """Verify both text completeness AND preserved line/paragraph breaks in a Lexical editor."""
        norm = MetaBrowserController._normalize_composer_text(expected_text)
        stripped = norm.strip("\n")
        if not stripped:
            return False
        lines = stripped.split("\n")
        nonempty_lines = [ln for ln in lines if ln.strip()]
        if not nonempty_lines:
            return False
        expected_nonempty_chars = sum(len(ln.strip()) for ln in nonempty_lines)
        min_chars = min(expected_nonempty_chars, max(1, int(expected_nonempty_chars * 0.8)))
        requires_newlines = len(nonempty_lines) >= 2
        has_blank_lines = "\n\n" in stripped

        if isinstance(snapshot, (int, float)):
            if requires_newlines:
                return False
            return int(snapshot) >= min(12, min_chars)

        if not isinstance(snapshot, dict) or snapshot.get("found") is False:
            return False

        inner_text = MetaBrowserController._normalize_composer_text(str(snapshot.get("inner_text") or ""))
        obs_nonempty_chars = snapshot.get("nonempty_chars")
        if obs_nonempty_chars is None:
            obs_nonempty_chars = sum(len(ln.strip()) for ln in inner_text.split("\n") if ln.strip())
            if not obs_nonempty_chars and snapshot.get("inner_len"):
                obs_nonempty_chars = int(snapshot["inner_len"])
        if int(obs_nonempty_chars or 0) < min_chars:
            return False

        if not requires_newlines:
            return True

        obs_lines = [ln for ln in inner_text.split("\n") if ln.strip()]
        obs_nonempty_lines = int(snapshot.get("nonempty_lines") or len(obs_lines))
        obs_newlines = int(snapshot.get("newline_count") if snapshot.get("newline_count") is not None else inner_text.count("\n"))
        obs_blocks = int(snapshot.get("block_count") or 0)

        if obs_nonempty_lines < len(nonempty_lines) or obs_newlines < (len(nonempty_lines) - 1):
            return False
        if has_blank_lines and ("\n\n" not in inner_text) and obs_blocks < len(lines):
            return False
        return True

    _FIND_EDITOR_JS = """() => {
        const all = Array.from(document.querySelectorAll('div[role="textbox"][contenteditable="true"]'));
        const inDialog = all.find(el => {
            if (!el.closest('[role="dialog"]')) return false;
            const r = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
            return !r || (r.width > 0 && r.height > 0);
        });
        if (inDialog) return inDialog;
        return all.find(el => {
            const r = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
            return r && r.width > 0 && r.height > 0;
        }) || all[0] || null;
    }"""

    def _read_lexical_snapshot(self, page: Any) -> dict[str, Any]:
        res = page.evaluate(
            f"""() => {{
                const el = ({self._FIND_EDITOR_JS})();
                if (!el) return {{ found: false }};
                const inner = (el.innerText || '').replace(/\\r\\n/g, '\\n').replace(/\\r/g, '\\n');
                const lines = inner.split('\\n').map(s => s.trim()).filter(Boolean);
                const nonemptyChars = lines.reduce((acc, s) => acc + s.length, 0);
                return {{
                    found: true,
                    inner_text: inner,
                    inner_len: inner.trim().length,
                    nonempty_chars: nonemptyChars,
                    newline_count: (inner.match(/\\n/g) || []).length,
                    nonempty_lines: lines.length,
                    block_count: el.querySelectorAll('p, div').length,
                }};
            }}"""
        )
        return res if isinstance(res, dict) else {"found": False}

    def _clear_lexical_editor(self, page: Any) -> None:
        """Select and clear all editor text via native editing commands so Lexical reconciles cleanly."""
        cleared = page.evaluate(
            f"""() => {{
                const el = ({self._FIND_EDITOR_JS})();
                if (!el) return 0;
                el.focus();
                try {{
                    const r = document.createRange();
                    r.selectNodeContents(el);
                    const s = window.getSelection();
                    if (s) {{ s.removeAllRanges(); s.addRange(r); }}
                    document.execCommand('selectAll', false, null);
                    document.execCommand('delete', false, null);
                }} catch (_) {{}}
                return (el.innerText || '').trim().length;
            }}"""
        )
        if cleared:
            try:
                page.keyboard.press("Backspace")
            except Exception:
                pass
        time.sleep(0.15)

    @staticmethod
    def _fill_success_result(snap: dict[str, Any], method: str) -> dict[str, Any]:
        return {
            "ok": True,
            "len": int(snap.get("inner_len") or 0),
            "newline_count": int(snap.get("newline_count") or 0),
            "nonempty_lines": int(snap.get("nonempty_lines") or 0),
            "method": method,
        }

    def _fill_lexical_editor(self, page: Any, text: str) -> dict[str, Any]:
        """Fill a React/Lexical contenteditable textbox cleanly while preserving paragraph line breaks."""
        base_loc = page.locator('div[role="textbox"][contenteditable="true"]').first
        if base_loc.count() == 0:
            return {"ok": False, "error": "textbox_not_found"}
        dialog_loc = page.locator('[role="dialog"] div[role="textbox"][contenteditable="true"]').first
        loc = dialog_loc if dialog_loc.count() > 0 else base_loc

        normalized = self._normalize_composer_text(text)
        lines = normalized.strip("\n").split("\n") if normalized.strip() else []
        requires_newlines = len([ln for ln in lines if ln.strip()]) >= 2
        html_payload = self._build_lexical_paste_html(normalized)

        loc.click()
        time.sleep(0.4)

        def _try_paste() -> None:
            page.evaluate(
                f"""(payload) => {{
                    const el = ({self._FIND_EDITOR_JS})();
                    if (!el) return;
                    el.focus();
                    try {{
                        const dt = new DataTransfer();
                        if (payload.html) dt.setData('text/html', payload.html);
                        dt.setData('text/plain', payload.text);
                        const ev = new ClipboardEvent('paste', {{ clipboardData: dt, bubbles: true, cancelable: true }});
                        el.dispatchEvent(ev);
                    }} catch (_) {{}}
                }}""",
                {"text": normalized, "html": html_payload},
            )

        def _try_line_by_line() -> None:
            loc.click()
            time.sleep(0.2)
            for idx, line in enumerate(lines):
                if line:
                    page.evaluate(
                        f"""(ln) => {{
                            const el = ({self._FIND_EDITOR_JS})();
                            if (el) {{ el.focus(); document.execCommand('insertText', false, ln); }}
                        }}""",
                        line,
                    )
                if idx < len(lines) - 1:
                    page.keyboard.press("Enter")
                    time.sleep(0.04)

        def _try_insert_paragraph() -> None:
            loc.click()
            time.sleep(0.2)
            page.evaluate(
                f"""(lineList) => {{
                    const el = ({self._FIND_EDITOR_JS})();
                    if (!el) return;
                    el.focus();
                    for (let i = 0; i < lineList.length; i++) {{
                        const ln = lineList[i];
                        if (ln) document.execCommand('insertText', false, ln);
                        if (i < lineList.length - 1) document.execCommand('insertParagraph', false, null);
                    }}
                }}""",
                lines,
            )

        strategies: list[tuple[str, Any]] = [
            ("paste_event", _try_paste),
            ("line_by_line", _try_line_by_line),
            ("insert_paragraph", _try_insert_paragraph),
        ]
        if not requires_newlines:
            strategies.append(("fill", lambda: loc.fill(normalized)))

        snap: dict[str, Any] = {}
        for attempt_idx, (method, run_fn) in enumerate(strategies):
            if attempt_idx > 0 and snap.get("inner_len"):
                self._clear_lexical_editor(page)
            run_fn()
            time.sleep(0.5)
            snap = self._read_lexical_snapshot(page)
            if self._is_lexical_fill_valid(snap, normalized):
                return self._fill_success_result(snap, method)

        obs_chars = int(snap.get("nonempty_chars") or snap.get("inner_len") or 0)
        return {
            "ok": False,
            "error": "newlines_not_preserved" if (requires_newlines and obs_chars > 0) else "composer_fill_incomplete",
            "len": int(snap.get("inner_len") or 0),
            "newline_count": int(snap.get("newline_count") or 0),
            "nonempty_lines": int(snap.get("nonempty_lines") or 0),
            "expected_nonempty_lines": len([ln for ln in lines if ln.strip()]),
        }

    def _wait_for_facebook_media_ready(
        self,
        page: Any,
        *,
        has_video: bool,
        timeout_sec: int = 480,
    ) -> dict[str, Any]:
        """Wait until attached Facebook photo/video finishes uploading and the primary button enables."""
        deadline = time.time() + max(45, int(timeout_sec))
        last_state: dict[str, Any] = {}
        # Give Facebook enough time to register the file input, morph into Create reel, and begin uploading
        time.sleep(5.0 if has_video else 2.5)
        saw_uploading = False
        while time.time() < deadline:
            state = page.evaluate(
                r"""() => {
                    const txt = (document.body.innerText || '');
                    const upMatch = txt.match(/Uploading\s*\d*%?/i);
                    const checkingCopyright = /Checking for copyrighted content/i.test(txt);
                    const uploading = !!upMatch || checkingCopyright || /\b(processing|preparing video|encoding)\b/i.test(txt);
                    const durMatch = txt.match(/Uploaded media[\s\S]{0,120}\b\d+:\d{2}\b/i);
                    const hasThumbCards = document.querySelectorAll('img[src^="blob:"], img[src*="scontent"]').length >= 2;
                    const hasVideoControls = !!document.querySelector('[aria-label="Edit video"], [aria-label="Remove video"]');
                    const hasImgEl = !!document.querySelector('[aria-label*="Edit photo"], [aria-label*="Remove photo"], img[src^="blob:"]');
                    const postBtn = document.querySelector('[role="button"][aria-label="Post"], [role="button"][aria-label="Schedule"]');
                    const disabled = postBtn ? (postBtn.getAttribute('aria-disabled') === 'true') : true;
                    const errMatch = txt.match(/(couldn.?t upload|upload failed|video is too long|unsupported format|something went wrong)/i);
                    return {
                        uploading,
                        upText: upMatch ? upMatch[0] : '',
                        hasDuration: !!durMatch,
                        hasThumbCards,
                        hasVideoControls,
                        hasImgEl,
                        postBtnFound: !!postBtn,
                        postBtnDisabled: disabled,
                        errorText: errMatch ? errMatch[0] : ''
                    };
                }"""
            )
            if isinstance(state, dict):
                last_state = state
                if state.get("uploading"):
                    saw_uploading = True
                if state.get("errorText"):
                    return {"ready": False, "reason": "upload_error", "state": state}
                if has_video:
                    # Video is genuinely uploaded once `Uploading` is gone AND Facebook displays the decoded duration (`1:32`, `6:40`, etc.)
                    video_done = (
                        not state.get("uploading")
                        and not state.get("postBtnDisabled")
                        and (bool(state.get("hasDuration")) or (bool(state.get("hasThumbCards")) and bool(state.get("hasVideoControls"))))
                    )
                    if video_done:
                        time.sleep(3.0)
                        recheck = page.evaluate(
                            r"""() => {
                                const txt = (document.body.innerText || '');
                                const uploading = /Uploading\s*\d*%?/i.test(txt);
                                const postBtn = document.querySelector('[role="button"][aria-label="Post"], [role="button"][aria-label="Schedule"]');
                                return { uploading, disabled: postBtn ? (postBtn.getAttribute('aria-disabled') === 'true') : true };
                            }"""
                        )
                        if isinstance(recheck, dict) and not recheck.get("uploading") and not recheck.get("disabled"):
                            return {"ready": True, "saw_uploading": saw_uploading, "state": state}
                else:
                    if not state.get("uploading") and not state.get("postBtnDisabled") and state.get("hasImgEl"):
                        return {"ready": True, "state": state}
            time.sleep(3.0)
        return {"ready": False, "reason": "timeout", "saw_uploading": saw_uploading, "state": last_state}

    def _drive_facebook_schedule_picker(self, page: Any, sched_info: dict[str, Any]) -> dict[str, Any]:
        """Configure Facebook's native Professional Dashboard `Scheduling options` dialog (Reel & Post modes)."""
        # Mode A (Video/Reel composer): direct `Schedule` button at bottom-left next to `Post`
        direct_sched = page.evaluate(
            """() => {
                for (const el of document.querySelectorAll('[role="button"], button')) {
                    if ((el.innerText || '').trim() === 'Schedule' && el.getAttribute('aria-disabled') !== 'true') {
                        el.setAttribute('data-roshi-sched-btn', '1');
                        return true;
                    }
                }
                return false;
            }"""
        )
        if direct_sched:
            page.locator('[data-roshi-sched-btn="1"]').first.click()
            time.sleep(2.0)
        else:
            # Mode B (Text/Photo composer): `More post options` -> `Schedule post`
            more_loc = page.locator('[aria-label="More post options"]').first
            if more_loc.count() == 0:
                return {"scheduled_configured": False, "reason": "schedule_trigger_not_found"}
            more_loc.click()
            time.sleep(1.5)
            clicked_menu = page.evaluate(
                """() => {
                    for (const el of document.querySelectorAll('[role="menuitem"], [role="button"]')) {
                        if (/^schedule post/i.test((el.innerText || '').trim())) {
                            el.setAttribute('data-roshi-sched-menu', '1');
                            return true;
                        }
                    }
                    return false;
                }"""
            )
            if not clicked_menu:
                return {"scheduled_configured": False, "reason": "schedule_menuitem_not_found"}
            page.locator('[data-roshi-sched-menu="1"]').first.click()
            time.sleep(2.0)

        radio_ok = False
        for attempt in range(4):
            radio_ok = bool(
                page.evaluate(
                    """() => {
                        const r = document.querySelector('input[type="radio"][value="SCHEDULE_FOR_LATER"]');
                        if (r) {
                            if (!r.checked) r.click();
                            return true;
                        }
                        // In Reel Scheduling options, "Schedule for later" is often pre-selected and Date/Time inputs are already mounted
                        const inputs = Array.from(document.querySelectorAll('input[type="text"]'));
                        const hasDate = inputs.some(el => ((el.closest('label')?.innerText || el.parentElement?.innerText || '') + ' ' + (el.getAttribute('aria-label') || '')).toLowerCase().includes('date'));
                        const hasTime = inputs.some(el => ((el.closest('label')?.innerText || el.parentElement?.innerText || '') + ' ' + (el.getAttribute('aria-label') || '')).toLowerCase().includes('time'));
                        return hasDate && hasTime;
                    }"""
                )
            )
            if radio_ok:
                break
            if attempt == 1 and direct_sched:
                page.locator('[data-roshi-sched-btn="1"]').first.click()
            time.sleep(1.5)
        if not radio_ok:
            return {"scheduled_configured": False, "reason": "schedule_radio_not_found"}
        time.sleep(1.0)

        fb_date = sched_info["fb_date"]
        fb_time = sched_info["fb_time"]

        def _set_labeled_input(label_word: str, target_val: str) -> dict[str, Any]:
            idx_info = page.evaluate(
                """(lbl) => {
                    const inputs = Array.from(document.querySelectorAll('input[type="text"]'));
                    for (let i = 0; i < inputs.length; i++) {
                        const el = inputs[i];
                        const near = ((el.closest('label')?.innerText || el.parentElement?.innerText || '') + ' ' + (el.getAttribute('aria-label') || '')).toLowerCase();
                        if (near.includes(lbl)) {
                            el.setAttribute('data-roshi-sched-field', lbl);
                            return { found: true, index: i, prev: el.value || '' };
                        }
                    }
                    return { found: false };
                }""",
                label_word.lower(),
            )
            if not (isinstance(idx_info, dict) and idx_info.get("found")):
                return {"ok": False, "reason": f"{label_word}_input_not_found"}
            loc = page.locator(f'input[data-roshi-sched-field="{label_word.lower()}"]').first
            loc.click()
            time.sleep(0.35)
            # Clear existing prefilled value cleanly and type the new value so React updates controlled state
            page.evaluate(
                """(lbl) => {
                    const el = document.querySelector(`input[data-roshi-sched-field="${lbl}"]`);
                    if (el) { el.focus(); el.select(); }
                }""",
                label_word.lower(),
            )
            loc.fill(target_val)
            time.sleep(0.45)
            page.keyboard.press("Enter")
            time.sleep(0.35)
            page.keyboard.press("Tab")
            time.sleep(0.35)
            val_now = page.evaluate(
                """(lbl) => {
                    const el = document.querySelector(`input[data-roshi-sched-field="${lbl}"]`);
                    return el ? el.value : '';
                }""",
                label_word.lower(),
            )
            return {"ok": bool(val_now), "value": val_now, "target": target_val}

        date_res = _set_labeled_input("date", fb_date)
        time_res = _set_labeled_input("time", fb_time)
        time.sleep(1.0)

        done_tagged = page.evaluate(
            """() => {
                const btns = Array.from(document.querySelectorAll('[role="dialog"] [role="button"], [role="button"][aria-label="Done"], [role="button"]'));
                for (const b of btns) {
                    const t = (b.innerText || '').trim();
                    const a = b.getAttribute('aria-label') || '';
                    if ((t === 'Done' || a === 'Done') && b.getAttribute('aria-disabled') !== 'true') {
                        b.setAttribute('data-roshi-sched-done', '1');
                        return { found: true };
                    }
                }
                return { found: false, tail: (document.body.innerText || '').slice(-600) };
            }"""
        )
        if not (isinstance(done_tagged, dict) and done_tagged.get("found")):
            return {
                "scheduled_configured": False,
                "reason": "done_button_disabled_or_missing",
                "date_res": date_res,
                "time_res": time_res,
                "details": done_tagged,
            }
        page.locator('[data-roshi-sched-done="1"]').first.click()
        time.sleep(1.8)
        return {
            "scheduled_configured": True,
            "date_res": date_res,
            "time_res": time_res,
        }

    def publish_browser_post(
        self,
        *,
        platform: str,
        body: str,
        media_paths: list[str] | None = None,
        link: str = "",
        target_url: str = "",
        schedule_at: str = "",
        upload_timeout_sec: int = 300,
        dry_run: bool = True,
        confirm: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        activate_tab: bool = False,
    ) -> dict[str, Any]:
        """Dry-run-gated live browser post publisher & native scheduler via TWiN's Bridge (Facebook & Threads)."""
        plat = platform.strip().lower()
        if plat not in ("facebook", "threads"):
            raise ValueError(f"Browser publishing currently supports 'facebook' and 'threads', got {platform!r}.")
        pol = self._policy()
        pol.assert_mutation_allowed(
            "publish_meta_post",
            platform=plat,
            dry_run=dry_run,
            confirm=confirm,
        )
        full_body = body.strip()
        if link and link.strip() and link.strip() not in full_body:
            full_body = f"{full_body}\n\n{link.strip()}" if full_body else link.strip()
        if not full_body and not media_paths:
            raise ValueError("Provide post body text, media_paths, or both.")

        validated_media = validate_media_paths(media_paths)
        clean_media = [m["path"] for m in validated_media]
        has_video = any(m["kind"] == "video" for m in validated_media)
        sched_info = parse_schedule_datetime(schedule_at) if str(schedule_at or "").strip() else None
        if sched_info and plat != "facebook":
            raise ValueError("Native browser scheduling is currently supported for platform='facebook'.")

        eff_target_url = (
            target_url.strip()
            or ("https://www.facebook.com/post/create" if plat == "facebook" else "https://www.threads.com/")
        )

        if dry_run:
            draft = self.vault.save_draft(
                platform=plat,
                kind="scheduled_post" if sched_info else "post",
                target_id=eff_target_url,
                target_label=eff_target_url,
                body=full_body,
                media_paths=clean_media,
                scheduled_for=(sched_info or {}).get("iso_utc", ""),
                status="previewed",
                metadata={"mode": "browser", "media": validated_media, "schedule": sched_info},
            )
            self.vault.record_audit(
                action="publish_browser_post",
                platform=plat,
                dry_run=True,
                status="preview",
                summary=f"Dry-run preview staged for {plat} ({len(full_body)} chars, {len(clean_media)} media)",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "mode": "browser",
                "draft_id": draft["draft_id"],
                "preview": {
                    "platform": plat,
                    "target_url": eff_target_url,
                    "body": full_body,
                    "char_count": len(full_body),
                    "media": validated_media,
                    "schedule": sched_info,
                },
                "instruction": "Confirm exact platform, target, text, media, and schedule, then re-call with dry_run=False, confirm=True.",
            }

        bid, pdir = self._resolve_target(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        session = ensure_twin_bridge_session(
            eff_target_url,
            browser_id=bid,
            profile_directory=pdir or None,
            account_hint=account_hint,
            mcp_id=SERVICE_ID,
            wait_seconds=18.0,
            wake_if_closed=True,
            raise_if_installed=True,
        )
        if session is None:
            raise RuntimeError(f"TWiN's Bridge is not active for {bid} ({pdir or 'Default'}).")
        client = TwinBridgeClient(
            mcp_id=SERVICE_ID,
            session_id=str(session.get("session_id") or ""),
            browser_id=bid,
            profile_directory=pdir,
            account_hint=account_hint or "",
        )
        _ctx, page, opened_new = client.open_context_and_page(
            eff_target_url,
            match_prefixes=[eff_target_url] if plat == "facebook" else _PLATFORM_MATCH_PREFIXES.get(plat),
            activate=bool(activate_tab),
            focus_window=False,
            service_name=f"{SERVICE_NAME} · {PLATFORM_META[plat]['label']}",
            status_text="Scheduling post…" if sched_info else "Publishing post…",
        )
        try:
            if plat == "facebook":
                if "/post/create" not in page.url and not target_url:
                    page.goto(eff_target_url)
                page.scripting_action(
                    "wait_selector",
                    {"selector": 'div[role="textbox"][contenteditable="true"]', "state": "visible", "timeout_ms": 20000},
                )
                time.sleep(1.5)
                if any(hint in page.url.lower() for hint in _LOGIN_URL_HINTS):
                    return {"status": "needs_user_login", "platform": plat, "current_url": page.url}

                # Upload media FIRST so Facebook finishes morphing `Create post` -> `Create reel` before we enter caption
                upload_state: dict[str, Any] = {"ready": True}
                if clean_media:
                    file_sel = 'input[type="file"][accept*="video"]' if has_video else 'input[type="file"]'
                    file_loc = page.locator(file_sel).first
                    if file_loc.count() == 0:
                        file_loc = page.locator('input[type="file"]').first
                    if file_loc.count() == 0:
                        return {"status": "file_input_not_found", "platform": plat}
                    file_loc.set_input_files(clean_media)
                    upload_state = self._wait_for_facebook_media_ready(
                        page,
                        has_video=has_video,
                        timeout_sec=upload_timeout_sec,
                    )
                    if not upload_state.get("ready"):
                        return {
                            "status": "media_upload_incomplete",
                            "platform": plat,
                            "media": validated_media,
                            "upload_state": upload_state,
                        }

                if full_body:
                    fill_res = self._fill_lexical_editor(page, full_body)
                    if not fill_res.get("ok"):
                        return {"status": "composer_fill_failed", "platform": plat, "details": fill_res}
                    time.sleep(1.2)

                sched_res: dict[str, Any] | None = None
                if sched_info:
                    sched_res = self._drive_facebook_schedule_picker(page, sched_info)
                    if not sched_res.get("scheduled_configured"):
                        return {
                            "status": "filled_awaiting_schedule",
                            "platform": plat,
                            "schedule": sched_info,
                            "details": sched_res,
                        }

                # Click primary submit button via real pointer click (`locator.click()`):
                # When scheduled, Facebook changes the primary blue button label to `Schedule post` (or `Schedule reel` / `Schedule`).
                primary_labels = ("Schedule post", "Schedule reel", "Schedule", "Post") if sched_info else ("Post",)
                submitted_label = ""
                for lbl in primary_labels:
                    tagged = page.evaluate(
                        """(label) => {
                            const btns = Array.from(document.querySelectorAll('[role="button"][aria-label], [role="button"], button'));
                            // Prefer the primary submit button with matching aria-label first, else last visible matching button
                            for (const b of btns) {
                                const a = (b.getAttribute('aria-label') || '').trim();
                                if (a === label && b.getAttribute('aria-disabled') !== 'true') {
                                    b.setAttribute('data-roshi-submit-btn', label);
                                    return true;
                                }
                            }
                            for (const b of btns.reverse()) {
                                const t = (b.innerText || '').trim();
                                if (t === label && b.getAttribute('aria-disabled') !== 'true') {
                                    b.setAttribute('data-roshi-submit-btn', label);
                                    return true;
                                }
                            }
                            return false;
                        }""",
                        lbl,
                    )
                    if tagged:
                        page.locator(f'[data-roshi-submit-btn="{lbl}"]').first.click()
                        submitted_label = lbl
                        break

                if not submitted_label:
                    return {
                        "status": "filled_awaiting_submit",
                        "platform": plat,
                        "schedule": sched_info,
                        "message": "Filled the Facebook composer and attached media, but the Post/Schedule button was not enabled.",
                    }

                # Wait for submission confirmation / redirect away from /post/create
                confirm_deadline = time.time() + 60.0
                final_url = page.url
                confirmed = False
                while time.time() < confirm_deadline:
                    time.sleep(2.5)
                    info = page.scripting_action("page_info") or {}
                    final_url = str(info.get("url") or page.url)
                    if "/post/create" not in final_url:
                        confirmed = True
                        break
                    toast = page.evaluate(
                        """() => {
                            const txt = (document.body.innerText || '');
                            return /(your post has been scheduled|post scheduled|reel scheduled|your reel is being processed|your post is now published|shared to your profile|processing your video)/i.test(txt);
                        }"""
                    )
                    if toast:
                        confirmed = True
                        break

                post_status = "scheduled" if sched_info else "published"
                post_rec = self.vault.upsert_post(
                    platform="facebook",
                    body=full_body,
                    post_type="video" if has_video else ("photo" if clean_media else "post"),
                    author_name=str(session.get("profile_email") or pdir or "Facebook Profile"),
                    media=validated_media,
                    permalink=final_url if confirmed and "/post/create" not in final_url else "",
                    status=post_status,
                    published_at=(sched_info or {}).get("iso_utc", ""),
                    source="twin_bridge_browser",
                )
                self.vault.record_audit(
                    action="publish_browser_post",
                    platform="facebook",
                    dry_run=False,
                    status=post_status,
                    summary=f"{post_status.title()} Facebook post via TWiN's Bridge ({len(full_body)} chars, {len(clean_media)} media)",
                    details={"post_id": post_rec["post_id"], "schedule": sched_info, "final_url": final_url},
                )
                return {
                    "status": post_status,
                    "connection_mode": "twin_bridge",
                    "platform": "facebook",
                    "submitted_via": submitted_label,
                    "confirmed": confirmed,
                    "final_url": final_url,
                    "post_id": post_rec["post_id"],
                    "media": validated_media,
                    "schedule": sched_info,
                    "schedule_details": sched_res,
                }

            # Threads live browser publish
            time.sleep(2.5)
            if any(hint in page.url.lower() for hint in _LOGIN_URL_HINTS):
                return {"status": "needs_user_login", "platform": plat, "current_url": page.url}
            page.evaluate(
                """() => {
                    const triggers = Array.from(document.querySelectorAll('[role="button"], a'));
                    for (const el of triggers) {
                        const t = ((el.getAttribute('aria-label') || '') + ' ' + (el.innerText || '')).trim();
                        if (/^(create|new thread|start a thread|post)$/i.test(t) || /what.?s new/i.test(t)) {
                            el.click();
                            return true;
                        }
                    }
                    return false;
                }"""
            )
            time.sleep(1.8)
            fill_res = self._fill_lexical_editor(page, full_body)
            if not fill_res.get("ok"):
                return {"status": "composer_not_found", "platform": "threads", "details": fill_res}
            if clean_media:
                file_loc = page.locator('input[type="file"]').first
                if file_loc.count() > 0:
                    file_loc.set_input_files(clean_media)
                    time.sleep(5.0 if has_video else 2.5)
            posted = page.evaluate(
                """() => {
                    const btns = Array.from(document.querySelectorAll('[role="dialog"] [role="button"], [role="button"], button'));
                    for (const b of btns.reverse()) {
                        const t = (b.innerText || '').trim();
                        if (t === 'Post' && b.getAttribute('aria-disabled') !== 'true') {
                            b.click();
                            return true;
                        }
                    }
                    return false;
                }"""
            )
            if not posted:
                return {"status": "filled_awaiting_submit", "platform": "threads"}
            time.sleep(3.0)
            post_rec = self.vault.upsert_post(
                platform="threads",
                body=full_body,
                post_type="video" if has_video else ("photo" if clean_media else "thread"),
                author_name=str(session.get("profile_email") or pdir or "Threads Profile"),
                media=validated_media,
                status="published",
                source="twin_bridge_browser",
            )
            self.vault.record_audit(
                action="publish_browser_post",
                platform="threads",
                dry_run=False,
                status="published",
                summary=f"Published Threads post via TWiN's Bridge ({len(full_body)} chars, {len(clean_media)} media)",
            )
            return {
                "status": "published",
                "connection_mode": "twin_bridge",
                "platform": "threads",
                "post_id": post_rec["post_id"],
                "media": validated_media,
            }
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new and locals().get("confirmed", False):
                try:
                    page.close()
                except Exception:
                    pass
