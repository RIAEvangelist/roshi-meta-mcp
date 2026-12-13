"""Official Meta Graph API, Instagram Graph API, Threads API & WhatsApp Cloud API client.

Supports:
  - Encrypted per-account token storage under `<TWiN/Roshi-MCP>/meta/state/tokens/<slug>.enc.json`
    (Windows DPAPI / cross-platform authenticated PBKDF2-HMAC-SHA256).
  - Facebook Pages, Posts, Comments, Page Insights, and Meta Business Suite Ad Accounts.
  - Instagram Professional (Business/Creator) Media, Reels, Comments, Insights & 2-step Publishing.
  - Threads (`graph.threads.net`) Profile, Posts, Replies, Insights & 2-step Publishing.
  - WhatsApp Cloud API template / text messaging.

Safety Invariants:
  - NEVER logs or returns raw access tokens or app secrets; scrubs tokens from HTTP errors.
  - All outbound mutations (`publish_*`, `reply_to_comment`, `send_whatsapp_cloud_message`)
    default to `dry_run=True` preview and require `dry_run=False, confirm=True` while enforcing
    `MetaPolicy` (`read_only_mode`, `allowed_platforms`, ignore lists).
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any

import httpx

from .config import (
    META_GRAPH_BASE_URL,
    THREADS_GRAPH_BASE_URL,
    ensure_private_dir,
    get_default_config_dir,
    mask_secret,
)
from .crypto import read_encrypted_json, write_encrypted_json
from .policy import MetaPolicy, load_policy
from .vault import MetaVault

_TOKEN_SCRUB_RE = re.compile(r"(?:access_token=)[^&\s]+|(?:EAA|IGQV|THAA)[A-Za-z0-9_\-]{12,}")


def _scrub_tokens(text: str) -> str:
    return _TOKEN_SCRUB_RE.sub("[REDACTED-TOKEN]", str(text or ""))


def _slug(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in (value or "default").strip().lower())[:64]


def _token_path(account_id: str, config_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(config_dir or get_default_config_dir()) / "tokens")
    return base / f"{_slug(account_id)}.enc.json"


def store_api_credentials(
    *,
    account_id: str,
    platform: str,
    access_token: str,
    app_id: str = "",
    app_secret: str = "",
    page_id: str = "",
    ig_business_id: str = "",
    threads_user_id: str = "",
    whatsapp_phone_number_id: str = "",
    business_id: str = "",
    display_name: str = "",
    handle: str = "",
    vault: MetaVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt and store Meta Graph / Threads / WhatsApp Cloud API credentials locally."""
    tok = str(access_token or "").strip()
    if not tok:
        raise ValueError("access_token is required.")
    payload = {
        "account_id": account_id,
        "platform": platform.strip().lower(),
        "access_token": tok,
        "app_id": str(app_id or "").strip(),
        "app_secret": str(app_secret or "").strip(),
        "page_id": str(page_id or "").strip(),
        "ig_business_id": str(ig_business_id or "").strip(),
        "threads_user_id": str(threads_user_id or "").strip(),
        "whatsapp_phone_number_id": str(whatsapp_phone_number_id or "").strip(),
        "business_id": str(business_id or "").strip(),
        "saved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    path = _token_path(account_id, config_dir)
    write_encrypted_json(path, payload, config_dir=config_dir)

    if vault is not None:
        vault.upsert_account(
            account_id=account_id,
            platform=platform,
            handle=handle,
            display_name=display_name or handle or account_id,
            account_type="business" if platform in ("business_suite", "facebook", "instagram") else "creator",
            connection_mode="graph_api",
            page_id=page_id,
            ig_business_id=ig_business_id,
            token_configured=True,
            token_preview=tok,
            status="connected",
            metadata={
                "app_id": app_id,
                "threads_user_id": threads_user_id,
                "whatsapp_phone_number_id": whatsapp_phone_number_id,
                "business_id": business_id,
            },
        )
    return {
        "status": "stored_encrypted",
        "account_id": account_id,
        "platform": platform.strip().lower(),
        "token_configured": True,
        "token_preview": mask_secret(tok),
        "storage_path": str(path),
    }


def load_api_credentials(account_id: str, config_dir: Path | None = None) -> dict[str, Any]:
    path = _token_path(account_id, config_dir)
    if not path.is_file():
        raise FileNotFoundError(f"No encrypted Meta API credentials found for account {account_id!r}.")
    return read_encrypted_json(path, config_dir=config_dir)


def has_api_credentials(account_id: str, config_dir: Path | None = None) -> bool:
    return _token_path(account_id, config_dir).is_file()


class MetaGraphClient:
    """HTTP client for Meta Graph API, Instagram Graph API, Threads API, and WhatsApp Cloud API."""

    def __init__(
        self,
        *,
        vault: MetaVault | None = None,
        config_dir: Path | None = None,
        policy: MetaPolicy | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or MetaVault(config_dir=config_dir)
        self._policy_override = policy
        self.timeout = float(timeout)

    def _policy(self) -> MetaPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _request(
        self,
        method: str,
        url: str,
        *,
        access_token: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {access_token}"}
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.request(method, url, params=params, json=json_body, headers=headers)
            data = resp.json() if resp.content else {}
            if resp.status_code >= 400:
                err_msg = _scrub_tokens(str((data.get("error") or {}).get("message") or resp.text or f"HTTP {resp.status_code}"))
                raise RuntimeError(f"Meta API error ({resp.status_code}): {err_msg}")
            return data if isinstance(data, dict) else {"data": data}
        except httpx.HTTPError as exc:
            raise RuntimeError(f"Meta API request failed: {_scrub_tokens(str(exc))}") from exc

    def verify_account(self, account_id: str) -> dict[str, Any]:
        creds = load_api_credentials(account_id, self.config_dir)
        plat = str(creds.get("platform") or "facebook").lower()
        tok = str(creds["access_token"])
        if plat == "threads":
            me = self._request(
                "GET",
                f"{THREADS_GRAPH_BASE_URL}/me",
                access_token=tok,
                params={"fields": "id,username,name,threads_profile_picture_url,threads_biography"},
            )
            self.vault.upsert_account(
                account_id=account_id,
                platform="threads",
                handle=str(me.get("username") or ""),
                display_name=str(me.get("name") or me.get("username") or ""),
                external_id=str(me.get("id") or ""),
                connection_mode="graph_api",
                status="connected",
            )
            return {"status": "verified", "platform": "threads", "profile": me}

        me = self._request(
            "GET",
            f"{META_GRAPH_BASE_URL}/me",
            access_token=tok,
            params={"fields": "id,name"},
        )
        pages = self._request(
            "GET",
            f"{META_GRAPH_BASE_URL}/me/accounts",
            access_token=tok,
            params={"fields": "id,name,category,instagram_business_account{id,username,name}"},
        )
        page_list = pages.get("data") or []
        self.vault.upsert_account(
            account_id=account_id,
            platform=plat,
            display_name=str(me.get("name") or ""),
            external_id=str(me.get("id") or ""),
            connection_mode="graph_api",
            status="connected",
            metadata={"pages_count": len(page_list)},
        )
        return {
            "status": "verified",
            "platform": plat,
            "profile": me,
            "pages": page_list,
        }

    def sync_graph_account(
        self,
        account_id: str,
        *,
        limit: int = 25,
        include_insights: bool = True,
    ) -> dict[str, Any]:
        creds = load_api_credentials(account_id, self.config_dir)
        plat = str(creds.get("platform") or "facebook").lower()
        pol = self._policy()
        pol.assert_allowed(platform=plat, account_id=account_id)
        tok = str(creds["access_token"])

        synced = {"posts": 0, "comments": 0, "insights": 0}

        if plat == "threads":
            uid = creds.get("threads_user_id") or "me"
            res = self._request(
                "GET",
                f"{THREADS_GRAPH_BASE_URL}/{uid}/threads",
                access_token=tok,
                params={"fields": "id,media_type,text,permalink,timestamp,username", "limit": limit},
            )
            for item in res.get("data") or []:
                self.vault.upsert_post(
                    platform="threads",
                    account_id=account_id,
                    external_post_id=str(item.get("id") or ""),
                    post_type=str(item.get("media_type") or "thread").lower(),
                    author_handle=str(item.get("username") or ""),
                    author_name=str(item.get("username") or ""),
                    body=str(item.get("text") or ""),
                    permalink=str(item.get("permalink") or ""),
                    published_at=str(item.get("timestamp") or ""),
                    source="graph_api",
                    raw=item,
                )
                synced["posts"] += 1
        elif plat == "instagram":
            ig_id = creds.get("ig_business_id") or "me"
            res = self._request(
                "GET",
                f"{META_GRAPH_BASE_URL}/{ig_id}/media",
                access_token=tok,
                params={
                    "fields": "id,caption,media_type,media_url,permalink,timestamp,like_count,comments_count,username",
                    "limit": limit,
                },
            )
            for item in res.get("data") or []:
                mtype = str(item.get("media_type") or "post").lower()
                self.vault.upsert_post(
                    platform="instagram",
                    account_id=account_id,
                    external_post_id=str(item.get("id") or ""),
                    post_type="reel" if mtype == "video" else mtype,
                    author_handle=str(item.get("username") or ""),
                    author_name=str(item.get("username") or ""),
                    body=str(item.get("caption") or ""),
                    media=[{"url": item["media_url"]}] if item.get("media_url") else [],
                    permalink=str(item.get("permalink") or ""),
                    likes_count=int(item.get("like_count") or 0),
                    comments_count=int(item.get("comments_count") or 0),
                    published_at=str(item.get("timestamp") or ""),
                    source="graph_api",
                    raw=item,
                )
                synced["posts"] += 1
            if include_insights and ig_id != "me":
                try:
                    ins = self._request(
                        "GET",
                        f"{META_GRAPH_BASE_URL}/{ig_id}/insights",
                        access_token=tok,
                        params={"metric": "impressions,reach,profile_views", "period": "day"},
                    )
                    metrics_map = {
                        str(m.get("name")): ((m.get("values") or [{}])[-1].get("value") or 0)
                        for m in (ins.get("data") or [])
                    }
                    self.vault.record_insights_snapshot(
                        platform="instagram",
                        account_id=account_id,
                        entity_id=ig_id,
                        entity_name=account_id,
                        reach=int(metrics_map.get("reach") or 0),
                        impressions=int(metrics_map.get("impressions") or 0),
                        profile_views=int(metrics_map.get("profile_views") or 0),
                        metrics=metrics_map,
                    )
                    synced["insights"] += 1
                except Exception:
                    pass
        else:
            # Facebook Page or Meta Business Suite
            target_id = creds.get("page_id") or "me"
            res = self._request(
                "GET",
                f"{META_GRAPH_BASE_URL}/{target_id}/posts",
                access_token=tok,
                params={"fields": "id,message,story,created_time,permalink_url,from", "limit": limit},
            )
            for item in res.get("data") or []:
                author = (item.get("from") or {}).get("name") or ""
                self.vault.upsert_post(
                    platform=plat,
                    account_id=account_id,
                    external_post_id=str(item.get("id") or ""),
                    post_type="post",
                    author_name=str(author),
                    group_or_page=target_id,
                    body=str(item.get("message") or item.get("story") or ""),
                    permalink=str(item.get("permalink_url") or ""),
                    published_at=str(item.get("created_time") or ""),
                    source="graph_api",
                    raw=item,
                )
                synced["posts"] += 1
            if include_insights and target_id != "me":
                try:
                    ins = self._request(
                        "GET",
                        f"{META_GRAPH_BASE_URL}/{target_id}/insights",
                        access_token=tok,
                        params={"metric": "page_impressions,page_post_engagements", "period": "day"},
                    )
                    metrics_map = {
                        str(m.get("name")): ((m.get("values") or [{}])[-1].get("value") or 0)
                        for m in (ins.get("data") or [])
                    }
                    self.vault.record_insights_snapshot(
                        platform=plat,
                        account_id=account_id,
                        entity_id=target_id,
                        entity_name=account_id,
                        impressions=int(metrics_map.get("page_impressions") or 0),
                        engagements=int(metrics_map.get("page_post_engagements") or 0),
                        metrics=metrics_map,
                    )
                    synced["insights"] += 1
                except Exception:
                    pass

        self.vault.mark_account_synced(account_id)
        self.vault.record_audit(
            action="sync_graph_account",
            platform=plat,
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Graph API sync complete: {synced}",
            details=synced,
        )
        return {"status": "synced", "account_id": account_id, "platform": plat, "synced": synced}

    # ── Dry-Run-Gated Publishing & Messaging ──────────────────────────────────

    def publish_post(
        self,
        *,
        platform: str,
        account_id: str,
        body: str,
        media_url: str = "",
        link: str = "",
        scheduled_publish_time: int | None = None,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        plat = platform.strip().lower()
        pol = self._policy()
        pol.assert_mutation_allowed(
            "publish_post",
            platform=plat,
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
        )
        preview = {
            "platform": plat,
            "account_id": account_id,
            "body": body,
            "media_url": media_url,
            "link": link,
            "scheduled_publish_time": scheduled_publish_time,
        }
        if dry_run:
            draft = self.vault.save_draft(
                platform=plat,
                account_id=account_id,
                kind="post",
                body=body,
                media_paths=[media_url] if media_url else [],
                scheduled_for=str(scheduled_publish_time or ""),
                status="previewed",
                metadata={"link": link},
            )
            self.vault.record_audit(
                action="publish_post",
                platform=plat,
                account_id=account_id,
                dry_run=True,
                status="preview",
                summary=f"Dry-run preview staged as draft {draft['draft_id']}",
                details=preview,
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": preview,
                "instruction": "Review the staged draft preview and re-call with dry_run=False, confirm=True to publish.",
            }

        creds = load_api_credentials(account_id, self.config_dir)
        tok = str(creds["access_token"])

        if plat == "threads":
            uid = creds.get("threads_user_id") or "me"
            create_params: dict[str, Any] = {"media_type": "IMAGE" if media_url else "TEXT", "text": body}
            if media_url:
                create_params["image_url"] = media_url
            container = self._request("POST", f"{THREADS_GRAPH_BASE_URL}/{uid}/threads", access_token=tok, params=create_params)
            pub = self._request(
                "POST",
                f"{THREADS_GRAPH_BASE_URL}/{uid}/threads_publish",
                access_token=tok,
                params={"creation_id": container.get("id")},
            )
            ext_id = str(pub.get("id") or "")
        elif plat == "instagram":
            ig_id = creds.get("ig_business_id")
            if not ig_id:
                raise ValueError("Instagram Graph publishing requires ig_business_id stored on the account.")
            if not media_url:
                raise ValueError("Instagram Graph API requires a public media_url (image or video) to publish.")
            container = self._request(
                "POST",
                f"{META_GRAPH_BASE_URL}/{ig_id}/media",
                access_token=tok,
                params={"image_url": media_url, "caption": body},
            )
            pub = self._request(
                "POST",
                f"{META_GRAPH_BASE_URL}/{ig_id}/media_publish",
                access_token=tok,
                params={"creation_id": container.get("id")},
            )
            ext_id = str(pub.get("id") or "")
        else:
            page_id = creds.get("page_id") or "me"
            params: dict[str, Any] = {"message": body}
            if link:
                params["link"] = link
            if scheduled_publish_time:
                params["published"] = "false"
                params["scheduled_publish_time"] = str(int(scheduled_publish_time))
            pub = self._request("POST", f"{META_GRAPH_BASE_URL}/{page_id}/feed", access_token=tok, params=params)
            ext_id = str(pub.get("id") or "")

        self.vault.upsert_post(
            platform=plat,
            account_id=account_id,
            external_post_id=ext_id,
            body=body,
            status="scheduled" if scheduled_publish_time else "published",
            source="graph_api_publish",
        )
        self.vault.record_audit(
            action="publish_post",
            platform=plat,
            account_id=account_id,
            dry_run=False,
            status="published",
            summary=f"Published to {plat} ({ext_id})",
            details={"external_id": ext_id},
        )
        return {"status": "published", "platform": plat, "external_id": ext_id}

    def reply_to_comment(
        self,
        *,
        platform: str,
        account_id: str,
        target_id: str,
        message: str,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        plat = platform.strip().lower()
        pol = self._policy()
        pol.assert_mutation_allowed(
            "reply_to_comment",
            platform=plat,
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
        )
        if dry_run:
            draft = self.vault.save_draft(
                platform=plat,
                account_id=account_id,
                kind="comment_reply",
                target_id=target_id,
                body=message,
                status="previewed",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": {"platform": plat, "target_id": target_id, "message": message},
            }

        creds = load_api_credentials(account_id, self.config_dir)
        tok = str(creds["access_token"])
        if plat == "instagram":
            res = self._request(
                "POST",
                f"{META_GRAPH_BASE_URL}/{target_id}/replies",
                access_token=tok,
                params={"message": message},
            )
        else:
            res = self._request(
                "POST",
                f"{META_GRAPH_BASE_URL}/{target_id}/comments",
                access_token=tok,
                params={"message": message},
            )
        ext_id = str(res.get("id") or "")
        self.vault.record_audit(
            action="reply_to_comment",
            platform=plat,
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Replied on {plat} target {target_id} ({ext_id})",
        )
        return {"status": "replied", "platform": plat, "external_id": ext_id}

    def send_whatsapp_cloud_message(
        self,
        *,
        account_id: str,
        to_phone: str,
        body: str,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_whatsapp_cloud_message",
            platform="whatsapp",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            contact=to_phone,
        )
        if dry_run:
            draft = self.vault.save_draft(
                platform="whatsapp",
                account_id=account_id,
                kind="message",
                target_id=to_phone,
                target_label=to_phone,
                body=body,
                status="previewed",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": {"platform": "whatsapp", "to_phone": to_phone, "body": body},
            }

        creds = load_api_credentials(account_id, self.config_dir)
        tok = str(creds["access_token"])
        phone_id = creds.get("whatsapp_phone_number_id")
        if not phone_id:
            raise ValueError("whatsapp_phone_number_id is required on the WhatsApp Cloud API account.")
        res = self._request(
            "POST",
            f"{META_GRAPH_BASE_URL}/{phone_id}/messages",
            access_token=tok,
            json_body={
                "messaging_product": "whatsapp",
                "to": to_phone,
                "type": "text",
                "text": {"body": body},
            },
        )
        self.vault.record_audit(
            action="send_whatsapp_cloud_message",
            platform="whatsapp",
            account_id=account_id,
            dry_run=False,
            status="sent",
            summary=f"Sent WhatsApp Cloud message to {to_phone}",
        )
        return {"status": "sent", "platform": "whatsapp", "response": res}
