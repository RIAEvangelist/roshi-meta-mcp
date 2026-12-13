"""Non-destructive SHA-256 SQLite FTS5 local vault for Roshi's Meta MCP.

Stores accounts, conversations, messages, posts/Reels/Stories/Threads, comments,
insights snapshots, drafts/scheduled items, watch rules, and immutable audit logs
under `<TWiN/Roshi-MCP>/meta/vault/meta_vault.db`.

Chain-of-Custody Invariants:
  - Never deletes historical vaulted messages or posts if edited or deleted remotely;
    preserves `original_text`, `edit_history_json`, `deleted_remotely_at`, and `sha256`.
  - All read/search/export methods enforce `MetaPolicy` ignore lists and redaction rules.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from . import SUPPORTED_PLATFORMS
from .config import ensure_private_dir, get_default_exports_dir, get_default_vault_dir, mask_secret
from .policy import MetaPolicy, load_policy


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class MetaVault:
    """SQLite FTS5 vault spanning Facebook, Messenger, Instagram, Threads, WhatsApp, and Business Suite."""

    def __init__(self, db_path: Path | None = None, *, config_dir: Path | None = None) -> None:
        vault_dir = ensure_private_dir(db_path.parent if db_path else get_default_vault_dir())
        self.db_path = (db_path or (vault_dir / "meta_vault.db")).resolve()
        self.config_dir = config_dir
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    platform TEXT NOT NULL,
                    handle TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    account_type TEXT DEFAULT 'personal',
                    connection_mode TEXT DEFAULT 'twin_bridge',
                    profile_directory TEXT DEFAULT '',
                    browser_id TEXT DEFAULT 'chrome',
                    external_id TEXT DEFAULT '',
                    page_id TEXT DEFAULT '',
                    ig_business_id TEXT DEFAULT '',
                    token_configured INTEGER DEFAULT 0,
                    token_preview TEXT DEFAULT '',
                    status TEXT DEFAULT 'configured',
                    last_synced_at TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS conversations (
                    conversation_id TEXT PRIMARY KEY,
                    platform TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    external_thread_id TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    participants_json TEXT DEFAULT '[]',
                    is_group INTEGER DEFAULT 0,
                    unread_count INTEGER DEFAULT 0,
                    last_message_at TEXT DEFAULT '',
                    last_snippet TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    external_message_id TEXT DEFAULT '',
                    sender_name TEXT DEFAULT '',
                    sender_id TEXT DEFAULT '',
                    direction TEXT DEFAULT 'inbound',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history_json TEXT DEFAULT '[]',
                    attachments_json TEXT DEFAULT '[]',
                    reactions_json TEXT DEFAULT '[]',
                    sent_at TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    sha256 TEXT NOT NULL,
                    raw_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS posts (
                    post_id TEXT PRIMARY KEY,
                    platform TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    external_post_id TEXT DEFAULT '',
                    post_type TEXT DEFAULT 'post',
                    author_name TEXT DEFAULT '',
                    author_handle TEXT DEFAULT '',
                    group_or_page TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history_json TEXT DEFAULT '[]',
                    media_json TEXT DEFAULT '[]',
                    permalink TEXT DEFAULT '',
                    status TEXT DEFAULT 'published',
                    likes_count INTEGER DEFAULT 0,
                    comments_count INTEGER DEFAULT 0,
                    shares_count INTEGER DEFAULT 0,
                    views_count INTEGER DEFAULT 0,
                    published_at TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    sha256 TEXT NOT NULL,
                    raw_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS comments (
                    comment_id TEXT PRIMARY KEY,
                    post_id TEXT DEFAULT '',
                    platform TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    external_comment_id TEXT DEFAULT '',
                    parent_comment_id TEXT DEFAULT '',
                    author_name TEXT DEFAULT '',
                    author_handle TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    likes_count INTEGER DEFAULT 0,
                    created_at_remote TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    sha256 TEXT NOT NULL,
                    raw_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS insights_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    platform TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    entity_id TEXT DEFAULT '',
                    entity_name TEXT DEFAULT '',
                    period TEXT DEFAULT 'day',
                    metric_date TEXT DEFAULT '',
                    followers INTEGER DEFAULT 0,
                    reach INTEGER DEFAULT 0,
                    impressions INTEGER DEFAULT 0,
                    engagements INTEGER DEFAULT 0,
                    profile_views INTEGER DEFAULT 0,
                    ad_spend_usd REAL DEFAULT 0.0,
                    metrics_json TEXT DEFAULT '{}',
                    captured_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS drafts (
                    draft_id TEXT PRIMARY KEY,
                    platform TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    kind TEXT NOT NULL,
                    target_id TEXT DEFAULT '',
                    target_label TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    media_paths_json TEXT DEFAULT '[]',
                    scheduled_for TEXT DEFAULT '',
                    status TEXT DEFAULT 'draft',
                    last_preview_at TEXT DEFAULT '',
                    published_external_id TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS watch_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    platform TEXT DEFAULT 'all',
                    keyword TEXT DEFAULT '',
                    sender_filter TEXT DEFAULT '',
                    action TEXT DEFAULT 'notify_agent_board',
                    enabled INTEGER DEFAULT 1,
                    hits_count INTEGER DEFAULT 0,
                    last_hit_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    platform TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    dry_run INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'ok',
                    summary TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    details_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
                    item_type,
                    item_id UNINDEXED,
                    platform,
                    account_id UNINDEXED,
                    author,
                    title,
                    body,
                    timestamp UNINDEXED
                );

                CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conversation_id, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_platform ON messages(platform, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_posts_platform ON posts(platform, published_at DESC);
                CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, created_at_remote DESC);
                CREATE INDEX IF NOT EXISTS idx_insights_platform ON insights_snapshots(platform, captured_at DESC);
                """
            )

    def _policy(self, policy: MetaPolicy | None = None) -> MetaPolicy:
        return policy if policy is not None else load_policy(self.config_dir)

    def _upsert_fts(
        self,
        conn: sqlite3.Connection,
        *,
        item_type: str,
        item_id: str,
        platform: str,
        account_id: str,
        author: str,
        title: str,
        body: str,
        timestamp: str,
    ) -> None:
        conn.execute(
            "DELETE FROM vault_fts WHERE item_type = ? AND item_id = ?",
            (item_type, item_id),
        )
        conn.execute(
            """
            INSERT INTO vault_fts (item_type, item_id, platform, account_id, author, title, body, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (item_type, item_id, platform, account_id, author, title, body, timestamp),
        )

    # ── Accounts ─────────────────────────────────────────────────────────────

    def upsert_account(
        self,
        *,
        platform: str,
        account_id: str | None = None,
        handle: str = "",
        display_name: str = "",
        account_type: str = "personal",
        connection_mode: str = "twin_bridge",
        profile_directory: str = "",
        browser_id: str = "chrome",
        external_id: str = "",
        page_id: str = "",
        ig_business_id: str = "",
        token_configured: bool | None = None,
        token_preview: str | None = None,
        status: str = "connected",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plat = platform.strip().lower()
        if plat not in SUPPORTED_PLATFORMS:
            raise ValueError(f"Unsupported Meta platform {platform!r}. Expected one of {SUPPORTED_PLATFORMS}.")
        now = _utc_now()
        slug = (handle or external_id or display_name or "default").strip().lower().replace("@", "").replace(" ", "_")
        aid = (account_id or f"{plat}:{slug}").strip()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
            if existing:
                meta_merged = json.loads(existing["metadata_json"] or "{}")
                if metadata:
                    meta_merged.update(metadata)
                tok_cfg = existing["token_configured"] if token_configured is None else (1 if token_configured else 0)
                tok_prev = existing["token_preview"] if token_preview is None else mask_secret(token_preview)
                conn.execute(
                    """
                    UPDATE accounts
                    SET handle=?, display_name=?, account_type=?, connection_mode=?,
                        profile_directory=?, browser_id=?, external_id=?, page_id=?, ig_business_id=?,
                        token_configured=?, token_preview=?, status=?, metadata_json=?, updated_at=?
                    WHERE account_id=?
                    """,
                    (
                        handle or existing["handle"],
                        display_name or existing["display_name"],
                        account_type or existing["account_type"],
                        connection_mode or existing["connection_mode"],
                        profile_directory or existing["profile_directory"],
                        browser_id or existing["browser_id"],
                        external_id or existing["external_id"],
                        page_id or existing["page_id"],
                        ig_business_id or existing["ig_business_id"],
                        tok_cfg,
                        tok_prev,
                        status or existing["status"],
                        json.dumps(meta_merged),
                        now,
                        aid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO accounts (
                        account_id, platform, handle, display_name, account_type, connection_mode,
                        profile_directory, browser_id, external_id, page_id, ig_business_id,
                        token_configured, token_preview, status, metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        aid,
                        plat,
                        handle,
                        display_name or handle or plat.title(),
                        account_type,
                        connection_mode,
                        profile_directory,
                        browser_id,
                        external_id,
                        page_id,
                        ig_business_id,
                        1 if token_configured else 0,
                        mask_secret(token_preview) if token_preview else "",
                        status,
                        json.dumps(metadata or {}),
                        now,
                        now,
                    ),
                )
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
        return self._account_row(row)

    def mark_account_synced(self, account_id: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE accounts SET last_synced_at = ?, updated_at = ? WHERE account_id = ?",
                (now, now, account_id),
            )

    def list_accounts(self, *, platform: str | None = None, policy: MetaPolicy | None = None) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM accounts"
        params: list[Any] = []
        if platform:
            sql += " WHERE platform = ?"
            params.append(platform.strip().lower())
        sql += " ORDER BY updated_at DESC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_platform_allowed(r["platform"]):
                continue
            if pol.is_ignored(account_id=r["account_id"]):
                continue
            out.append(self._account_row(r))
        return out

    def remove_account(self, account_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM accounts WHERE account_id = ?", (account_id,))
            return cur.rowcount > 0

    def _account_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "account_id": r["account_id"],
            "platform": r["platform"],
            "handle": r["handle"],
            "display_name": r["display_name"],
            "account_type": r["account_type"],
            "connection_mode": r["connection_mode"],
            "profile_directory": r["profile_directory"],
            "browser_id": r["browser_id"],
            "external_id": r["external_id"],
            "page_id": r["page_id"],
            "ig_business_id": r["ig_business_id"],
            "token_configured": bool(r["token_configured"]),
            "token_preview": r["token_preview"],
            "status": r["status"],
            "last_synced_at": r["last_synced_at"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Conversations & Messages ──────────────────────────────────────────────

    def upsert_conversation(
        self,
        *,
        platform: str,
        conversation_id: str | None = None,
        account_id: str = "",
        external_thread_id: str = "",
        title: str = "",
        participants: list[str] | None = None,
        is_group: bool = False,
        unread_count: int = 0,
        last_message_at: str = "",
        last_snippet: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plat = platform.strip().lower()
        cid = (
            conversation_id
            or f"{plat}:thread:{external_thread_id or _sha256_text(title or str(participants or ''))[:16]}"
        )
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO conversations (
                    conversation_id, platform, account_id, external_thread_id, title,
                    participants_json, is_group, unread_count, last_message_at,
                    last_snippet, metadata_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(conversation_id) DO UPDATE SET
                    account_id = CASE WHEN excluded.account_id != '' THEN excluded.account_id ELSE conversations.account_id END,
                    title = CASE WHEN excluded.title != '' THEN excluded.title ELSE conversations.title END,
                    participants_json = CASE WHEN excluded.participants_json != '[]' THEN excluded.participants_json ELSE conversations.participants_json END,
                    is_group = excluded.is_group,
                    unread_count = excluded.unread_count,
                    last_message_at = CASE WHEN excluded.last_message_at >= conversations.last_message_at THEN excluded.last_message_at ELSE conversations.last_message_at END,
                    last_snippet = CASE WHEN excluded.last_snippet != '' THEN excluded.last_snippet ELSE conversations.last_snippet END,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    cid,
                    plat,
                    account_id,
                    external_thread_id,
                    title,
                    json.dumps(participants or []),
                    1 if is_group else 0,
                    int(unread_count or 0),
                    last_message_at or now,
                    last_snippet,
                    json.dumps(metadata or {}),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM conversations WHERE conversation_id = ?", (cid,)).fetchone()
        return self._conv_row(row)

    def upsert_message(
        self,
        *,
        conversation_id: str,
        platform: str,
        body: str,
        sender_name: str = "",
        sender_id: str = "",
        account_id: str = "",
        external_message_id: str = "",
        direction: str = "inbound",
        attachments: list[dict[str, Any]] | None = None,
        reactions: list[dict[str, Any]] | None = None,
        sent_at: str = "",
        source: str = "live_sync",
        raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plat = platform.strip().lower()
        ts = sent_at or _utc_now()
        now = _utc_now()
        dedup_seed = f"{plat}|{conversation_id}|{external_message_id or ''}|{sender_name}|{ts}|{body}"
        mid = f"{plat}:msg:{external_message_id}" if external_message_id else f"{plat}:msg:{_sha256_text(dedup_seed)[:24]}"
        digest = _sha256_text(f"{mid}|{sender_name}|{ts}|{body}")

        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
            if existing:
                edit_hist = json.loads(existing["edit_history_json"] or "[]")
                if existing["body"] != body:
                    edit_hist.append({"previous_body": existing["body"], "recorded_at": now})
                conn.execute(
                    """
                    UPDATE messages
                    SET body=?, edit_history_json=?, attachments_json=?, reactions_json=?,
                        sha256=?, updated_at=?
                    WHERE message_id=?
                    """,
                    (
                        body,
                        json.dumps(edit_hist),
                        json.dumps(attachments or json.loads(existing["attachments_json"] or "[]")),
                        json.dumps(reactions or json.loads(existing["reactions_json"] or "[]")),
                        digest,
                        now,
                        mid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO messages (
                        message_id, conversation_id, platform, account_id, external_message_id,
                        sender_name, sender_id, direction, body, original_text, edit_history_json,
                        attachments_json, reactions_json, sent_at, source, sha256, raw_json,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mid,
                        conversation_id,
                        plat,
                        account_id,
                        external_message_id,
                        sender_name,
                        sender_id,
                        direction,
                        body,
                        body,
                        json.dumps(attachments or []),
                        json.dumps(reactions or []),
                        ts,
                        source,
                        digest,
                        json.dumps(raw or {}),
                        now,
                        now,
                    ),
                )
            self._upsert_fts(
                conn,
                item_type="message",
                item_id=mid,
                platform=plat,
                account_id=account_id,
                author=sender_name,
                title=conversation_id,
                body=body,
                timestamp=ts,
            )
            conn.execute(
                """
                UPDATE conversations
                SET last_message_at = CASE WHEN ? >= last_message_at THEN ? ELSE last_message_at END,
                    last_snippet = CASE WHEN ? >= last_message_at THEN ? ELSE last_snippet END,
                    updated_at = ?
                WHERE conversation_id = ?
                """,
                (ts, ts, ts, body[:180], now, conversation_id),
            )
            row = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
        self._evaluate_watch_rules(platform=plat, author=sender_name, text=body, item_ref=mid)
        return self._msg_row(row, policy=None)

    def list_conversations(
        self,
        *,
        platform: str | None = None,
        account_id: str | None = None,
        limit: int = 50,
        policy: MetaPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clauses: list[str] = []
        params: list[Any] = []
        if platform:
            clauses.append("platform = ?")
            params.append(platform.strip().lower())
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM conversations {where} ORDER BY last_message_at DESC LIMIT ?",
                (*params, max(1, min(int(limit), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_platform_allowed(r["platform"]):
                continue
            parts = json.loads(r["participants_json"] or "[]")
            if pol.is_ignored(
                account_id=r["account_id"],
                thread_id=r["conversation_id"],
                contact=r["title"] + " " + " ".join(str(p) for p in parts),
                text=r["last_snippet"],
            ):
                continue
            item = self._conv_row(r)
            item["last_snippet"] = pol.redact_text(item["last_snippet"])
            out.append(item)
        return out

    def get_messages(
        self,
        conversation_id: str,
        *,
        limit: int = 100,
        policy: MetaPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        pol.assert_allowed(thread_id=conversation_id)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM messages WHERE conversation_id = ? ORDER BY sent_at DESC LIMIT ?",
                (conversation_id, max(1, min(int(limit), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_platform_allowed(r["platform"]):
                continue
            if pol.is_ignored(
                account_id=r["account_id"],
                thread_id=r["conversation_id"],
                contact=r["sender_name"],
                text=r["body"],
            ):
                continue
            out.append(self._msg_row(r, policy=pol))
        return out

    def _conv_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "conversation_id": r["conversation_id"],
            "platform": r["platform"],
            "account_id": r["account_id"],
            "external_thread_id": r["external_thread_id"],
            "title": r["title"],
            "participants": json.loads(r["participants_json"] or "[]"),
            "is_group": bool(r["is_group"]),
            "unread_count": int(r["unread_count"] or 0),
            "last_message_at": r["last_message_at"],
            "last_snippet": r["last_snippet"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "updated_at": r["updated_at"],
        }

    def _msg_row(self, r: sqlite3.Row, *, policy: MetaPolicy | None) -> dict[str, Any]:
        body = policy.redact_text(r["body"]) if policy else r["body"]
        orig = policy.redact_text(r["original_text"]) if policy else r["original_text"]
        return {
            "message_id": r["message_id"],
            "conversation_id": r["conversation_id"],
            "platform": r["platform"],
            "account_id": r["account_id"],
            "external_message_id": r["external_message_id"],
            "sender_name": r["sender_name"],
            "sender_id": r["sender_id"],
            "direction": r["direction"],
            "body": body,
            "original_text": orig,
            "edit_history": json.loads(r["edit_history_json"] or "[]"),
            "attachments": json.loads(r["attachments_json"] or "[]"),
            "reactions": json.loads(r["reactions_json"] or "[]"),
            "sent_at": r["sent_at"],
            "deleted_remotely_at": r["deleted_remotely_at"],
            "source": r["source"],
            "sha256": r["sha256"],
        }

    # ── Posts, Reels, Stories, Threads & Comments ─────────────────────────────

    def upsert_post(
        self,
        *,
        platform: str,
        body: str = "",
        title: str = "",
        post_type: str = "post",
        account_id: str = "",
        external_post_id: str = "",
        author_name: str = "",
        author_handle: str = "",
        group_or_page: str = "",
        media: list[dict[str, Any]] | None = None,
        permalink: str = "",
        status: str = "published",
        likes_count: int = 0,
        comments_count: int = 0,
        shares_count: int = 0,
        views_count: int = 0,
        published_at: str = "",
        source: str = "live_sync",
        raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plat = platform.strip().lower()
        ts = published_at or _utc_now()
        now = _utc_now()
        pid = (
            f"{plat}:post:{external_post_id}"
            if external_post_id
            else f"{plat}:post:{_sha256_text(f'{plat}|{author_name}|{ts}|{title}|{body}')[:24]}"
        )
        digest = _sha256_text(f"{pid}|{author_name}|{ts}|{title}|{body}")
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM posts WHERE post_id = ?", (pid,)).fetchone()
            if existing:
                edit_hist = json.loads(existing["edit_history_json"] or "[]")
                if existing["body"] != body and body:
                    edit_hist.append({"previous_body": existing["body"], "recorded_at": now})
                conn.execute(
                    """
                    UPDATE posts
                    SET title=?, body=?, edit_history_json=?, media_json=?, permalink=?, status=?,
                        likes_count=?, comments_count=?, shares_count=?, views_count=?, sha256=?, updated_at=?
                    WHERE post_id=?
                    """,
                    (
                        title or existing["title"],
                        body or existing["body"],
                        json.dumps(edit_hist),
                        json.dumps(media if media is not None else json.loads(existing["media_json"] or "[]")),
                        permalink or existing["permalink"],
                        status or existing["status"],
                        int(likes_count or existing["likes_count"]),
                        int(comments_count or existing["comments_count"]),
                        int(shares_count or existing["shares_count"]),
                        int(views_count or existing["views_count"]),
                        digest,
                        now,
                        pid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO posts (
                        post_id, platform, account_id, external_post_id, post_type, author_name,
                        author_handle, group_or_page, title, body, original_text, edit_history_json,
                        media_json, permalink, status, likes_count, comments_count, shares_count,
                        views_count, published_at, source, sha256, raw_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        pid,
                        plat,
                        account_id,
                        external_post_id,
                        post_type,
                        author_name,
                        author_handle,
                        group_or_page,
                        title,
                        body,
                        body,
                        json.dumps(media or []),
                        permalink,
                        status,
                        int(likes_count or 0),
                        int(comments_count or 0),
                        int(shares_count or 0),
                        int(views_count or 0),
                        ts,
                        source,
                        digest,
                        json.dumps(raw or {}),
                        now,
                        now,
                    ),
                )
            self._upsert_fts(
                conn,
                item_type="post",
                item_id=pid,
                platform=plat,
                account_id=account_id,
                author=f"{author_name} {author_handle}".strip(),
                title=f"{group_or_page} {title}".strip(),
                body=body,
                timestamp=ts,
            )
            row = conn.execute("SELECT * FROM posts WHERE post_id = ?", (pid,)).fetchone()
        self._evaluate_watch_rules(platform=plat, author=author_name, text=f"{title} {body}", item_ref=pid)
        return self._post_row(row, policy=None)

    def list_posts(
        self,
        *,
        platform: str | None = None,
        account_id: str | None = None,
        post_type: str | None = None,
        limit: int = 50,
        policy: MetaPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clauses: list[str] = []
        params: list[Any] = []
        if platform:
            clauses.append("platform = ?")
            params.append(platform.strip().lower())
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        if post_type:
            clauses.append("post_type = ?")
            params.append(post_type.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM posts {where} ORDER BY published_at DESC LIMIT ?",
                (*params, max(1, min(int(limit), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_platform_allowed(r["platform"]):
                continue
            if pol.is_ignored(
                account_id=r["account_id"],
                contact=r["author_name"],
                group_name=r["group_or_page"],
                text=f"{r['title']} {r['body']}",
            ):
                continue
            out.append(self._post_row(r, policy=pol))
        return out

    def _post_row(self, r: sqlite3.Row, *, policy: MetaPolicy | None) -> dict[str, Any]:
        body = policy.redact_text(r["body"]) if policy else r["body"]
        title = policy.redact_text(r["title"]) if policy else r["title"]
        return {
            "post_id": r["post_id"],
            "platform": r["platform"],
            "account_id": r["account_id"],
            "external_post_id": r["external_post_id"],
            "post_type": r["post_type"],
            "author_name": r["author_name"],
            "author_handle": r["author_handle"],
            "group_or_page": r["group_or_page"],
            "title": title,
            "body": body,
            "media": json.loads(r["media_json"] or "[]"),
            "permalink": r["permalink"],
            "status": r["status"],
            "likes_count": int(r["likes_count"] or 0),
            "comments_count": int(r["comments_count"] or 0),
            "shares_count": int(r["shares_count"] or 0),
            "views_count": int(r["views_count"] or 0),
            "published_at": r["published_at"],
            "deleted_remotely_at": r["deleted_remotely_at"],
            "source": r["source"],
            "sha256": r["sha256"],
        }

    def upsert_comment(
        self,
        *,
        platform: str,
        body: str,
        post_id: str = "",
        account_id: str = "",
        external_comment_id: str = "",
        parent_comment_id: str = "",
        author_name: str = "",
        author_handle: str = "",
        likes_count: int = 0,
        created_at_remote: str = "",
        source: str = "live_sync",
        raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plat = platform.strip().lower()
        ts = created_at_remote or _utc_now()
        now = _utc_now()
        cid = (
            f"{plat}:cmt:{external_comment_id}"
            if external_comment_id
            else f"{plat}:cmt:{_sha256_text(f'{plat}|{post_id}|{author_name}|{ts}|{body}')[:24]}"
        )
        digest = _sha256_text(f"{cid}|{author_name}|{ts}|{body}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO comments (
                    comment_id, post_id, platform, account_id, external_comment_id, parent_comment_id,
                    author_name, author_handle, body, original_text, likes_count, created_at_remote,
                    source, sha256, raw_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(comment_id) DO UPDATE SET
                    body=excluded.body, likes_count=excluded.likes_count, sha256=excluded.sha256, updated_at=excluded.updated_at
                """,
                (
                    cid,
                    post_id,
                    plat,
                    account_id,
                    external_comment_id,
                    parent_comment_id,
                    author_name,
                    author_handle,
                    body,
                    body,
                    int(likes_count or 0),
                    ts,
                    source,
                    digest,
                    json.dumps(raw or {}),
                    now,
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                item_type="comment",
                item_id=cid,
                platform=plat,
                account_id=account_id,
                author=f"{author_name} {author_handle}".strip(),
                title=post_id,
                body=body,
                timestamp=ts,
            )
            row = conn.execute("SELECT * FROM comments WHERE comment_id = ?", (cid,)).fetchone()
        return {
            "comment_id": row["comment_id"],
            "post_id": row["post_id"],
            "platform": row["platform"],
            "author_name": row["author_name"],
            "body": row["body"],
            "likes_count": int(row["likes_count"] or 0),
            "created_at_remote": row["created_at_remote"],
            "sha256": row["sha256"],
        }

    def list_comments(
        self,
        *,
        post_id: str | None = None,
        platform: str | None = None,
        limit: int = 100,
        policy: MetaPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clauses: list[str] = []
        params: list[Any] = []
        if post_id:
            clauses.append("post_id = ?")
            params.append(post_id)
        if platform:
            clauses.append("platform = ?")
            params.append(platform.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM comments {where} ORDER BY created_at_remote DESC LIMIT ?",
                (*params, max(1, min(int(limit), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_platform_allowed(r["platform"]):
                continue
            if pol.is_ignored(account_id=r["account_id"], contact=r["author_name"], text=r["body"]):
                continue
            out.append(
                {
                    "comment_id": r["comment_id"],
                    "post_id": r["post_id"],
                    "platform": r["platform"],
                    "author_name": r["author_name"],
                    "author_handle": r["author_handle"],
                    "body": pol.redact_text(r["body"]),
                    "likes_count": int(r["likes_count"] or 0),
                    "created_at_remote": r["created_at_remote"],
                    "sha256": r["sha256"],
                }
            )
        return out

    # ── Insights & Analytics ──────────────────────────────────────────────────

    def record_insights_snapshot(
        self,
        *,
        platform: str,
        account_id: str = "",
        entity_id: str = "",
        entity_name: str = "",
        period: str = "day",
        metric_date: str = "",
        followers: int = 0,
        reach: int = 0,
        impressions: int = 0,
        engagements: int = 0,
        profile_views: int = 0,
        ad_spend_usd: float = 0.0,
        metrics: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        sid = f"ins_{uuid.uuid4().hex[:14]}"
        now = _utc_now()
        mdate = metric_date or now[:10]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO insights_snapshots (
                    snapshot_id, platform, account_id, entity_id, entity_name, period,
                    metric_date, followers, reach, impressions, engagements, profile_views,
                    ad_spend_usd, metrics_json, captured_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    platform.strip().lower(),
                    account_id,
                    entity_id,
                    entity_name,
                    period,
                    mdate,
                    int(followers or 0),
                    int(reach or 0),
                    int(impressions or 0),
                    int(engagements or 0),
                    int(profile_views or 0),
                    float(ad_spend_usd or 0.0),
                    json.dumps(metrics or {}),
                    now,
                ),
            )
        return {
            "snapshot_id": sid,
            "platform": platform.strip().lower(),
            "entity_name": entity_name,
            "metric_date": mdate,
            "followers": int(followers or 0),
            "reach": int(reach or 0),
            "impressions": int(impressions or 0),
            "engagements": int(engagements or 0),
            "profile_views": int(profile_views or 0),
            "ad_spend_usd": float(ad_spend_usd or 0.0),
            "captured_at": now,
        }

    def list_insights(
        self,
        *,
        platform: str | None = None,
        limit: int = 50,
        policy: MetaPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM insights_snapshots"
        params: list[Any] = []
        if platform:
            sql += " WHERE platform = ?"
            params.append(platform.strip().lower())
        sql += " ORDER BY captured_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            {
                "snapshot_id": r["snapshot_id"],
                "platform": r["platform"],
                "account_id": r["account_id"],
                "entity_id": r["entity_id"],
                "entity_name": r["entity_name"],
                "period": r["period"],
                "metric_date": r["metric_date"],
                "followers": int(r["followers"] or 0),
                "reach": int(r["reach"] or 0),
                "impressions": int(r["impressions"] or 0),
                "engagements": int(r["engagements"] or 0),
                "profile_views": int(r["profile_views"] or 0),
                "ad_spend_usd": float(r["ad_spend_usd"] or 0.0),
                "metrics": json.loads(r["metrics_json"] or "{}"),
                "captured_at": r["captured_at"],
            }
            for r in rows
            if pol.is_platform_allowed(r["platform"])
        ]

    # ── Drafts & Scheduled Content ────────────────────────────────────────────

    def save_draft(
        self,
        *,
        platform: str,
        kind: str,
        body: str,
        account_id: str = "",
        target_id: str = "",
        target_label: str = "",
        title: str = "",
        media_paths: list[str] | None = None,
        scheduled_for: str = "",
        status: str = "draft",
        metadata: dict[str, Any] | None = None,
        draft_id: str | None = None,
    ) -> dict[str, Any]:
        plat = platform.strip().lower()
        if plat not in SUPPORTED_PLATFORMS:
            raise ValueError(f"Unsupported platform: {platform!r}")
        now = _utc_now()
        did = draft_id or f"drf_{uuid.uuid4().hex[:12]}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO drafts (
                    draft_id, platform, account_id, kind, target_id, target_label, title,
                    body, media_paths_json, scheduled_for, status, last_preview_at,
                    metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(draft_id) DO UPDATE SET
                    target_id=excluded.target_id, target_label=excluded.target_label,
                    title=excluded.title, body=excluded.body, media_paths_json=excluded.media_paths_json,
                    scheduled_for=excluded.scheduled_for, status=excluded.status,
                    last_preview_at=excluded.last_preview_at, metadata_json=excluded.metadata_json,
                    updated_at=excluded.updated_at
                """,
                (
                    did,
                    plat,
                    account_id,
                    kind,
                    target_id,
                    target_label,
                    title,
                    body,
                    json.dumps(media_paths or []),
                    scheduled_for,
                    status,
                    now,
                    json.dumps(metadata or {}),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone()
        return self._draft_row(row)

    def list_drafts(self, *, platform: str | None = None, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if platform:
            clauses.append("platform = ?")
            params.append(platform.strip().lower())
        if status:
            clauses.append("status = ?")
            params.append(status.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM drafts {where} ORDER BY updated_at DESC LIMIT ?",
                (*params, max(1, min(int(limit), 200))),
            ).fetchall()
        return [self._draft_row(r) for r in rows]

    def mark_draft_published(self, draft_id: str, external_id: str) -> dict[str, Any] | None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE drafts SET status='published', published_external_id=?, updated_at=? WHERE draft_id=?",
                (external_id, now, draft_id),
            )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
        return self._draft_row(row) if row else None

    def delete_draft(self, draft_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM drafts WHERE draft_id = ?", (draft_id,))
            return cur.rowcount > 0

    def _draft_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "draft_id": r["draft_id"],
            "platform": r["platform"],
            "account_id": r["account_id"],
            "kind": r["kind"],
            "target_id": r["target_id"],
            "target_label": r["target_label"],
            "title": r["title"],
            "body": r["body"],
            "media_paths": json.loads(r["media_paths_json"] or "[]"),
            "scheduled_for": r["scheduled_for"],
            "status": r["status"],
            "last_preview_at": r["last_preview_at"],
            "published_external_id": r["published_external_id"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Watch Rules & Audit Log ───────────────────────────────────────────────

    def add_watch_rule(
        self,
        *,
        name: str,
        platform: str = "all",
        keyword: str = "",
        sender_filter: str = "",
        action: str = "notify_agent_board",
    ) -> dict[str, Any]:
        rid = f"wch_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO watch_rules (rule_id, name, platform, keyword, sender_filter, action, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (rid, name, platform.strip().lower(), keyword, sender_filter, action, now),
            )
        return {
            "rule_id": rid,
            "name": name,
            "platform": platform.strip().lower(),
            "keyword": keyword,
            "sender_filter": sender_filter,
            "action": action,
            "enabled": True,
            "hits_count": 0,
            "created_at": now,
        }

    def list_watch_rules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watch_rules ORDER BY created_at DESC").fetchall()
        return [
            {
                "rule_id": r["rule_id"],
                "name": r["name"],
                "platform": r["platform"],
                "keyword": r["keyword"],
                "sender_filter": r["sender_filter"],
                "action": r["action"],
                "enabled": bool(r["enabled"]),
                "hits_count": int(r["hits_count"] or 0),
                "last_hit_at": r["last_hit_at"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def toggle_watch_rule(self, rule_id: str, enabled: bool) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE watch_rules SET enabled=? WHERE rule_id=?", (1 if enabled else 0, rule_id))
            return cur.rowcount > 0

    def delete_watch_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM watch_rules WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

    def _evaluate_watch_rules(self, *, platform: str, author: str, text: str, item_ref: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            rules = conn.execute("SELECT * FROM watch_rules WHERE enabled = 1").fetchall()
            matched_ids: list[str] = []
            for r in rules:
                r_plat = str(r["platform"] or "all").lower()
                if r_plat not in ("all", "", platform):
                    continue
                kw = str(r["keyword"] or "").strip().lower()
                sf = str(r["sender_filter"] or "").strip().lower()
                if kw and kw not in text.lower():
                    continue
                if sf and sf not in author.lower():
                    continue
                if kw or sf:
                    matched_ids.append(r["rule_id"])
            for rid in matched_ids:
                conn.execute(
                    "UPDATE watch_rules SET hits_count = hits_count + 1, last_hit_at = ? WHERE rule_id = ?",
                    (now, rid),
                )

    def record_audit(
        self,
        *,
        action: str,
        platform: str = "",
        account_id: str = "",
        dry_run: bool = True,
        status: str = "ok",
        summary: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        aid = f"aud_{uuid.uuid4().hex[:14]}"
        now = _utc_now()
        payload_str = json.dumps(details or {}, sort_keys=True)
        digest = _sha256_text(f"{aid}|{action}|{platform}|{now}|{payload_str}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (audit_id, action, platform, account_id, dry_run, status, summary, sha256, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, action, platform, account_id, 1 if dry_run else 0, status, summary, digest, payload_str, now),
            )
        return {
            "audit_id": aid,
            "action": action,
            "platform": platform,
            "dry_run": bool(dry_run),
            "status": status,
            "summary": summary,
            "sha256": digest,
            "created_at": now,
        }

    def list_audit_log(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return [
            {
                "audit_id": r["audit_id"],
                "action": r["action"],
                "platform": r["platform"],
                "account_id": r["account_id"],
                "dry_run": bool(r["dry_run"]),
                "status": r["status"],
                "summary": r["summary"],
                "sha256": r["sha256"],
                "details": json.loads(r["details_json"] or "{}"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # ── Cross-Platform FTS5 Search & Stats ────────────────────────────────────

    def search(
        self,
        query: str,
        *,
        platform: str | None = None,
        item_type: str | None = None,
        limit: int = 30,
        policy: MetaPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clean_q = (query or "").strip()
        if not clean_q:
            return []
        safe_q = " ".join(f'"{tok.replace(chr(34), "")}"' for tok in clean_q.split() if tok.strip())
        clauses = ["vault_fts MATCH ?"]
        params: list[Any] = [safe_q]
        if platform:
            clauses.append("platform = ?")
            params.append(platform.strip().lower())
        if item_type:
            clauses.append("item_type = ?")
            params.append(item_type.strip().lower())
        sql = f"""
            SELECT item_type, item_id, platform, account_id, author, title, body, timestamp,
                   bm25(vault_fts) AS rank
            FROM vault_fts
            WHERE {' AND '.join(clauses)}
            ORDER BY rank ASC
            LIMIT ?
        """
        with self._connect() as conn:
            rows = conn.execute(sql, (*params, max(1, min(int(limit) * 2, 400)))).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_platform_allowed(r["platform"]):
                continue
            if pol.is_ignored(
                account_id=r["account_id"],
                contact=r["author"],
                thread_id=r["title"] if r["item_type"] == "message" else "",
                group_name=r["title"] if r["item_type"] == "post" else "",
                text=r["body"],
            ):
                continue
            results.append(
                {
                    "item_type": r["item_type"],
                    "item_id": r["item_id"],
                    "platform": r["platform"],
                    "account_id": r["account_id"],
                    "author": r["author"],
                    "title": pol.redact_text(r["title"]),
                    "snippet": pol.redact_text(r["body"])[:360],
                    "timestamp": r["timestamp"],
                }
            )
            if len(results) >= limit:
                break
        return results

    def get_stats(self, *, policy: MetaPolicy | None = None) -> dict[str, Any]:
        pol = self._policy(policy)
        with self._connect() as conn:
            counts = {
                "accounts": conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0],
                "conversations": conn.execute("SELECT COUNT(*) FROM conversations").fetchone()[0],
                "messages": conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
                "posts": conn.execute("SELECT COUNT(*) FROM posts").fetchone()[0],
                "comments": conn.execute("SELECT COUNT(*) FROM comments").fetchone()[0],
                "insights_snapshots": conn.execute("SELECT COUNT(*) FROM insights_snapshots").fetchone()[0],
                "drafts": conn.execute("SELECT COUNT(*) FROM drafts WHERE status != 'published'").fetchone()[0],
                "watch_rules": conn.execute("SELECT COUNT(*) FROM watch_rules WHERE enabled = 1").fetchone()[0],
            }
            by_plat: dict[str, dict[str, int]] = {}
            for plat in SUPPORTED_PLATFORMS:
                by_plat[plat] = {
                    "accounts": conn.execute("SELECT COUNT(*) FROM accounts WHERE platform=?", (plat,)).fetchone()[0],
                    "conversations": conn.execute("SELECT COUNT(*) FROM conversations WHERE platform=?", (plat,)).fetchone()[0],
                    "messages": conn.execute("SELECT COUNT(*) FROM messages WHERE platform=?", (plat,)).fetchone()[0],
                    "posts": conn.execute("SELECT COUNT(*) FROM posts WHERE platform=?", (plat,)).fetchone()[0],
                }
        return {
            "db_path": str(self.db_path),
            "counts": counts,
            "by_platform": by_plat,
            "policy_locked": pol.locked,
            "read_only_mode": pol.read_only_mode,
        }

    # ── SHA-256 Verified Export Bundle ────────────────────────────────────────

    def export_archive_bundle(
        self,
        *,
        platform: str | None = None,
        output_dir: Path | None = None,
        label: str = "meta-archive",
        policy: MetaPolicy | None = None,
    ) -> dict[str, Any]:
        pol = self._policy(policy)
        base_out = ensure_private_dir(output_dir or get_default_exports_dir())
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in (label or "meta-archive"))[:48]
        bundle_dir = ensure_private_dir(base_out / f"{safe_label}_{stamp}")

        conversations = self.list_conversations(platform=platform, limit=500, policy=pol)
        messages: list[dict[str, Any]] = []
        for c in conversations:
            messages.extend(self.get_messages(c["conversation_id"], limit=500, policy=pol))
        posts = self.list_posts(platform=platform, limit=500, policy=pol)
        comments = self.list_comments(platform=platform, limit=500, policy=pol)
        insights = self.list_insights(platform=platform, limit=200, policy=pol)

        json_path = bundle_dir / "archive.json"
        json_path.write_text(
            json.dumps(
                {
                    "exported_at": _utc_now(),
                    "platform_filter": platform or "all",
                    "conversations": conversations,
                    "messages": messages,
                    "posts": posts,
                    "comments": comments,
                    "insights": insights,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        csv_path = bundle_dir / "posts_and_messages.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["kind", "platform", "id", "timestamp", "author", "body", "sha256"])
            for p in posts:
                w.writerow(["post", p["platform"], p["post_id"], p["published_at"], p["author_name"], p["body"], p["sha256"]])
            for m in messages:
                w.writerow(["message", m["platform"], m["message_id"], m["sent_at"], m["sender_name"], m["body"], m["sha256"]])

        md_lines = [
            f"# Roshi's Meta MCP — Verified Local Archive ({platform or 'All Platforms'})",
            f"- Exported: `{_utc_now()}`",
            f"- Conversations: `{len(conversations)}` | Messages: `{len(messages)}` | Posts: `{len(posts)}` | Comments: `{len(comments)}`",
            "",
            "## Posts",
        ]
        for p in posts[:200]:
            md_lines.append(f"- **[{p['platform']}] {p['published_at']} — {p['author_name']}**: {p['body'][:300]} (`{p['sha256'][:12]}`)")
        md_lines.append("\n## Recent Messages")
        for m in messages[:200]:
            md_lines.append(f"- **[{m['platform']}] {m['sent_at']} — {m['sender_name']}**: {m['body'][:300]} (`{m['sha256'][:12]}`)")
        md_path = bundle_dir / "archive.md"
        md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

        files = [json_path, csv_path, md_path]
        manifest = {
            "service": "roshi-meta-mcp",
            "exported_at": _utc_now(),
            "platform_filter": platform or "all",
            "counts": {
                "conversations": len(conversations),
                "messages": len(messages),
                "posts": len(posts),
                "comments": len(comments),
                "insights": len(insights),
            },
            "files": [{"name": f.name, "bytes": f.stat().st_size, "sha256": _sha256_file(f)} for f in files],
        }
        manifest_path = bundle_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        manifest_sha = _sha256_file(manifest_path)

        self.record_audit(
            action="export_archive_bundle",
            platform=platform or "all",
            dry_run=False,
            status="ok",
            summary=f"Exported {len(posts)} posts, {len(messages)} messages to {bundle_dir}",
            details={"manifest_sha256": manifest_sha, "bundle_dir": str(bundle_dir)},
        )
        return {
            "status": "exported",
            "bundle_dir": str(bundle_dir),
            "manifest_path": str(manifest_path),
            "manifest_sha256": manifest_sha,
            "counts": manifest["counts"],
            "files": manifest["files"],
        }
