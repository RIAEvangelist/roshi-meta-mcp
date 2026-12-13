"""Offline Meta Data Export ("Download Your Information") ZIP / Folder / JSON / WhatsApp TXT Importer.

Supports:
  - Facebook DYI JSON exports (`posts/`, `messages/inbox/`, `comments/`, `pages/`)
  - Instagram DYI JSON exports (`content/posts_*.json`, `content/reels.json`, `messages/inbox/`, `comments/`)
  - Threads DYI JSON exports (`threads/`, `threads_and_replies.json`)
  - WhatsApp standard exported `.txt` chat transcripts (`[MM/DD/YY, HH:MM:SS] Name: Message` or `MM/DD/YY, HH:MM - Name: Message`)
  - Automatically repairs Meta's infamous UTF-8-encoded-as-Latin-1 mojibake!
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from .vault import MetaVault


def fix_meta_mojibake(value: Any) -> Any:
    """Repair Meta JSON export's Latin-1-encoded UTF-8 strings (e.g. `\\u00e2\\u0080\\u0099` -> `'`)."""
    if isinstance(value, str):
        try:
            repaired = value.encode("latin-1").decode("utf-8")
            return repaired
        except (UnicodeEncodeError, UnicodeDecodeError):
            return value
    if isinstance(value, list):
        return [fix_meta_mojibake(v) for v in value]
    if isinstance(value, dict):
        return {fix_meta_mojibake(k): fix_meta_mojibake(v) for k, v in value.items()}
    return value


def _ts_from_epoch(raw_ts: Any) -> str:
    if isinstance(raw_ts, (int, float)) and raw_ts > 0:
        val = float(raw_ts)
        if val > 10_000_000_000:
            val /= 1000.0
        return dt.datetime.fromtimestamp(val, tz=dt.timezone.utc).isoformat()
    if isinstance(raw_ts, str) and raw_ts.strip():
        return raw_ts.strip()
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _detect_platform(rel_path: str, hint: str | None = None) -> str:
    if hint and hint.strip().lower() not in ("", "auto"):
        return hint.strip().lower()
    low = rel_path.replace("\\", "/").lower()
    if "instagram" in low or "reels" in low or "ig_" in low:
        return "instagram"
    if "threads" in low:
        return "threads"
    if "whatsapp" in low or low.endswith(".txt"):
        return "whatsapp"
    if "messages/" in low or "inbox/" in low:
        return "messenger"
    return "facebook"


_WA_LINE_RE = re.compile(
    r"^(?:\[(?P<ts1>[^\]]+)\]\s+|(?P<ts2>\d{1,2}/\d{1,2}/\d{2,4},?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[APMapm]{2})?)\s*-\s*)(?P<sender>[^:]+):\s*(?P<body>.*)$"
)


def _import_whatsapp_text(
    vault: MetaVault,
    text: str,
    *,
    source_name: str,
    account_id: str,
) -> dict[str, int]:
    title = Path(source_name).stem.replace("WhatsApp Chat with ", "").strip() or "WhatsApp Chat"
    conv = vault.upsert_conversation(
        platform="whatsapp",
        account_id=account_id,
        external_thread_id=hashlib.sha256(title.encode("utf-8")).hexdigest()[:16],
        title=title,
        participants=[title],
    )
    count = 0
    for line in text.splitlines():
        m = _WA_LINE_RE.match(line.strip())
        if not m:
            continue
        ts_raw = (m.group("ts1") or m.group("ts2") or "").strip()
        sender = m.group("sender").strip()
        body = m.group("body").strip()
        if not body:
            continue
        vault.upsert_message(
            conversation_id=conv["conversation_id"],
            platform="whatsapp",
            account_id=account_id,
            sender_name=sender,
            body=body,
            sent_at=ts_raw,
            source="offline_export",
        )
        count += 1
    return {"conversations": 1 if count else 0, "messages": count, "posts": 0, "comments": 0}


def _import_json_payload(
    vault: MetaVault,
    rel_path: str,
    raw_obj: Any,
    *,
    platform_hint: str | None = None,
    account_id: str = "",
) -> dict[str, int]:
    obj = fix_meta_mojibake(raw_obj)
    counts = {"conversations": 0, "messages": 0, "posts": 0, "comments": 0}
    plat = _detect_platform(rel_path, platform_hint)

    # 1. Messenger / Instagram Inbox thread format: {"participants": [...], "messages": [...], "title": "..."}
    if isinstance(obj, dict) and isinstance(obj.get("messages"), list) and ("participants" in obj or "thread_path" in obj):
        msg_plat = "instagram" if "instagram" in rel_path.lower() or plat == "instagram" else "messenger"
        participants = [
            str(p.get("name") if isinstance(p, dict) else p).strip()
            for p in (obj.get("participants") or [])
            if p
        ]
        title = str(obj.get("title") or ", ".join(participants[:3]) or Path(rel_path).parent.name).strip()
        thread_id = str(obj.get("thread_path") or hashlib.sha256(f"{msg_plat}|{title}".encode("utf-8")).hexdigest()[:16])
        conv = vault.upsert_conversation(
            platform=msg_plat,
            account_id=account_id,
            external_thread_id=thread_id,
            title=title,
            participants=participants,
            is_group=len(participants) > 2,
        )
        counts["conversations"] += 1
        for msg in obj["messages"]:
            if not isinstance(msg, dict):
                continue
            sender = str(msg.get("sender_name") or msg.get("sender") or "").strip()
            content = str(msg.get("content") or msg.get("text") or "").strip()
            attachments: list[dict[str, Any]] = []
            for key in ("photos", "videos", "audio_files", "files"):
                for item in msg.get(key) or []:
                    if isinstance(item, dict) and item.get("uri"):
                        attachments.append({"kind": key, "uri": str(item["uri"])})
            if not content and attachments:
                content = f"[{len(attachments)} attachment(s)]"
            if not content:
                continue
            ts = _ts_from_epoch(msg.get("timestamp_ms") or msg.get("timestamp"))
            vault.upsert_message(
                conversation_id=conv["conversation_id"],
                platform=msg_plat,
                account_id=account_id,
                sender_name=sender,
                body=content,
                attachments=attachments,
                reactions=list(msg.get("reactions") or []),
                sent_at=ts,
                source="offline_export",
            )
            counts["messages"] += 1
        return counts

    # 2. Threads export (`text_post_app_text_posts` or `threads`)
    if isinstance(obj, dict) and any(k in obj for k in ("text_post_app_text_posts", "threads_and_replies", "threads")):
        items = (
            obj.get("text_post_app_text_posts")
            or obj.get("threads_and_replies")
            or obj.get("threads")
            or []
        )
        if isinstance(items, list):
            for entry in items:
                if not isinstance(entry, dict):
                    continue
                media_list = entry.get("media") if isinstance(entry.get("media"), list) else [entry]
                for m in media_list:
                    if not isinstance(m, dict):
                        continue
                    title = str(m.get("title") or m.get("text") or "").strip()
                    if not title:
                        continue
                    ts = _ts_from_epoch(m.get("creation_timestamp") or entry.get("timestamp"))
                    vault.upsert_post(
                        platform="threads",
                        account_id=account_id,
                        post_type="thread",
                        body=title,
                        published_at=ts,
                        source="offline_export",
                    )
                    counts["posts"] += 1
            return counts

    # 3. Comments export (`comments_v2` / `comments_media_comments`)
    if isinstance(obj, dict) and any(k in obj for k in ("comments_v2", "comments_media_comments", "post_comments")):
        items = obj.get("comments_v2") or obj.get("comments_media_comments") or obj.get("post_comments") or []
        if isinstance(items, list):
            for entry in items:
                if not isinstance(entry, dict):
                    continue
                body = ""
                author = ""
                ts_val = entry.get("timestamp")
                if isinstance(entry.get("data"), list) and entry["data"]:
                    c = (entry["data"][0] or {}).get("comment") or {}
                    body = str(c.get("comment") or "").strip()
                    author = str(c.get("author") or "").strip()
                    ts_val = ts_val or c.get("timestamp")
                elif isinstance(entry.get("string_map_data"), dict):
                    smd = entry["string_map_data"]
                    body = str((smd.get("Comment") or {}).get("value") or "").strip()
                    author = str((smd.get("Media Owner") or {}).get("value") or "").strip()
                    ts_val = (smd.get("Time") or {}).get("timestamp") or ts_val
                if not body:
                    continue
                vault.upsert_comment(
                    platform=plat if plat in ("facebook", "instagram", "threads") else "facebook",
                    account_id=account_id,
                    author_name=author,
                    body=body,
                    created_at_remote=_ts_from_epoch(ts_val),
                    source="offline_export",
                )
                counts["comments"] += 1
            return counts

    # 4. Posts / Reels export (list of posts or {"ig_reels_media": [...]} / {"status_updates": [...]})
    post_items: list[Any] = []
    if isinstance(obj, list):
        post_items = obj
    elif isinstance(obj, dict):
        for k in ("ig_reels_media", "ig_stories", "status_updates", "posts", "data"):
            if isinstance(obj.get(k), list):
                post_items = obj[k]
                break

    for entry in post_items:
        if not isinstance(entry, dict):
            continue
        body = ""
        title = str(entry.get("title") or "").strip()
        ts_val = entry.get("timestamp") or entry.get("creation_timestamp")
        media: list[dict[str, Any]] = []
        if isinstance(entry.get("data"), list):
            for d in entry["data"]:
                if isinstance(d, dict) and d.get("post"):
                    body = str(d["post"]).strip()
                    break
        if not body and isinstance(entry.get("media"), list):
            for m in entry["media"]:
                if isinstance(m, dict):
                    if m.get("title") and not body:
                        body = str(m["title"]).strip()
                    if m.get("uri"):
                        media.append({"uri": str(m["uri"])})
                    ts_val = ts_val or m.get("creation_timestamp")
        if not body:
            body = str(entry.get("caption") or entry.get("message") or entry.get("text") or title).strip()
        if not body and not media:
            continue
        post_type = "reel" if "reel" in rel_path.lower() else ("story" if "stor" in rel_path.lower() else "post")
        vault.upsert_post(
            platform=plat if plat in ("facebook", "instagram", "threads") else "facebook",
            account_id=account_id,
            post_type=post_type,
            title=title if title != body else "",
            body=body,
            media=media,
            published_at=_ts_from_epoch(ts_val),
            source="offline_export",
        )
        counts["posts"] += 1

    return counts


def import_meta_export(
    vault: MetaVault,
    source_path: str | Path,
    *,
    platform_hint: str | None = None,
    account_id: str = "",
) -> dict[str, Any]:
    """Import a Meta Download-Your-Information ZIP archive, directory, JSON file, or WhatsApp TXT log."""
    src = Path(source_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"Export source not found: {src}")

    totals = {"files_processed": 0, "conversations": 0, "messages": 0, "posts": 0, "comments": 0}
    errors: list[str] = []

    def _merge(c: dict[str, int]) -> None:
        for k in ("conversations", "messages", "posts", "comments"):
            totals[k] += int(c.get(k, 0))

    if src.is_file() and src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                low = info.filename.lower()
                if low.endswith(".json"):
                    try:
                        data = json.loads(zf.read(info).decode("utf-8", errors="replace"))
                        _merge(_import_json_payload(vault, info.filename, data, platform_hint=platform_hint, account_id=account_id))
                        totals["files_processed"] += 1
                    except Exception as exc:
                        errors.append(f"{info.filename}: {exc}")
                elif low.endswith(".txt"):
                    try:
                        txt = zf.read(info).decode("utf-8", errors="replace")
                        _merge(_import_whatsapp_text(vault, txt, source_name=info.filename, account_id=account_id))
                        totals["files_processed"] += 1
                    except Exception as exc:
                        errors.append(f"{info.filename}: {exc}")
    elif src.is_file() and src.suffix.lower() == ".json":
        data = json.loads(src.read_text(encoding="utf-8", errors="replace"))
        _merge(_import_json_payload(vault, src.name, data, platform_hint=platform_hint, account_id=account_id))
        totals["files_processed"] = 1
    elif src.is_file() and src.suffix.lower() == ".txt":
        txt = src.read_text(encoding="utf-8", errors="replace")
        _merge(_import_whatsapp_text(vault, txt, source_name=src.name, account_id=account_id))
        totals["files_processed"] = 1
    elif src.is_dir():
        for p in sorted(src.rglob("*")):
            if not p.is_file():
                continue
            rel = str(p.relative_to(src))
            low = p.suffix.lower()
            if low == ".json":
                try:
                    data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                    _merge(_import_json_payload(vault, rel, data, platform_hint=platform_hint, account_id=account_id))
                    totals["files_processed"] += 1
                except Exception as exc:
                    errors.append(f"{rel}: {exc}")
            elif low == ".txt":
                try:
                    txt = p.read_text(encoding="utf-8", errors="replace")
                    _merge(_import_whatsapp_text(vault, txt, source_name=rel, account_id=account_id))
                    totals["files_processed"] += 1
                except Exception as exc:
                    errors.append(f"{rel}: {exc}")
    else:
        raise ValueError(f"Unsupported import format: {src.name} (expected .zip, .json, .txt, or folder)")

    vault.record_audit(
        action="import_meta_export",
        platform=platform_hint or "auto",
        account_id=account_id,
        dry_run=False,
        status="ok" if not errors else "partial",
        summary=f"Imported {totals['posts']} posts, {totals['messages']} messages, {totals['comments']} comments from {src.name}",
        details={"source": str(src), "totals": totals, "error_count": len(errors)},
    )
    return {
        "status": "imported",
        "source": str(src),
        "totals": totals,
        "errors": errors[:20],
    }
