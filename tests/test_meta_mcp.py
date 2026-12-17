"""Comprehensive test suite for Roshi's Meta MCP (100% synthetic fixtures, zero PII)."""

from __future__ import annotations

import hashlib
import json
import urllib.request
import zipfile
from pathlib import Path

import pytest

from meta_mcp.crypto import read_encrypted_json, write_encrypted_json
from meta_mcp.dashboard import serve_dashboard
from meta_mcp.graph_api import MetaGraphClient, _scrub_tokens, load_api_credentials, store_api_credentials
from meta_mcp.hosting import authorize_request, disable_intranet, enable_intranet, get_hosting_status, rotate_token
from meta_mcp.importers import fix_meta_mojibake, import_meta_export
from meta_mcp.live_browser import MetaBrowserController
from meta_mcp.policy import MetaPolicy, PolicyLockedError, PolicyViolationError, load_policy, save_policy
from meta_mcp.server import mcp as meta_mcp_server
from meta_mcp.vault import MetaVault


def test_mcp_server_import_and_tools() -> None:
    assert meta_mcp_server is not None


def test_encrypted_token_roundtrip(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = MetaVault(db_path=tmp_path / "vault" / "meta.db", config_dir=cfg)
    fake_tok = "EAA" + "synthetic_test_token_value_1234567890"
    res = store_api_credentials(
        account_id="facebook:demo_page",
        platform="facebook",
        access_token=fake_tok,
        page_id="100000001",
        display_name="Demo Page",
        vault=vault,
        config_dir=cfg,
    )
    assert res["token_configured"] is True
    assert fake_tok not in json.dumps(res)
    raw_disk = Path(res["storage_path"]).read_text(encoding="utf-8")
    assert fake_tok not in raw_disk
    loaded = load_api_credentials("facebook:demo_page", cfg)
    assert loaded["access_token"] == fake_tok
    assert _scrub_tokens(f"failed access_token={fake_tok} ok") == "failed [REDACTED-TOKEN] ok"


def test_encrypted_json_helper(tmp_path: Path) -> None:
    p = tmp_path / "secret.enc.json"
    write_encrypted_json(p, {"secret_key": "super_secret_value_xyz", "num": 42}, config_dir=tmp_path)
    assert "super_secret_value_xyz" not in p.read_text(encoding="utf-8")
    assert read_encrypted_json(p, config_dir=tmp_path) == {"secret_key": "super_secret_value_xyz", "num": 42}


def test_policy_lock_redaction_and_mutation_guards(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    pol = MetaPolicy(
        locked=True,
        read_only_mode=False,
        require_dry_run_confirmation=True,
        ignored_contacts=["Secret Contact"],
        ignored_keywords=["confidential"],
    )
    save_policy(pol, cfg, from_cli=True)

    loaded = load_policy(cfg)
    assert loaded.locked is True
    with pytest.raises(PolicyLockedError):
        save_policy(MetaPolicy(locked=False), cfg, from_cli=False)

    # Dry-run succeeds; unconfirmed live mutation raises PolicyViolationError
    loaded.assert_mutation_allowed("publish_post", platform="facebook", dry_run=True, confirm=False)
    with pytest.raises(PolicyViolationError):
        loaded.assert_mutation_allowed("publish_post", platform="facebook", dry_run=False, confirm=False)
    loaded.assert_mutation_allowed("publish_post", platform="facebook", dry_run=False, confirm=True)

    # Redaction strips Meta tokens and 2FA codes
    fake_tok = "EAA" + "synthetic_example_token_1234567890"
    sample = f"Your verification code is 482910 and token {fake_tok}"
    redacted = loaded.redact_text(sample)
    assert "482910" not in redacted
    assert fake_tok not in redacted


def test_vault_crud_fts5_watch_rules_and_export(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = MetaVault(db_path=tmp_path / "vault" / "meta.db", config_dir=cfg)

    vault.upsert_account(platform="instagram", handle="demo_creator", display_name="Demo Creator")
    vault.add_watch_rule(name="Launch alert", platform="all", keyword="launch")

    conv = vault.upsert_conversation(
        platform="messenger",
        account_id="messenger:demo",
        external_thread_id="t_101",
        title="Jane Doe",
        participants=["Jane Doe", "John Smith"],
    )
    m1 = vault.upsert_message(
        conversation_id=conv["conversation_id"],
        platform="messenger",
        external_message_id="m_1",
        sender_name="Jane Doe",
        body="First draft of the product launch message",
        sent_at="2026-01-10T10:00:00Z",
    )
    # Non-destructive edit history preservation
    m2 = vault.upsert_message(
        conversation_id=conv["conversation_id"],
        platform="messenger",
        external_message_id="m_1",
        sender_name="Jane Doe",
        body="Updated product launch message with date",
        sent_at="2026-01-10T10:00:00Z",
    )
    assert m1["message_id"] == m2["message_id"]
    assert m2["original_text"] == "First draft of the product launch message"
    assert len(m2["edit_history"]) == 1

    vault.upsert_post(
        platform="threads",
        author_name="Demo Creator",
        body="Excited for our local-first launch on Threads!",
        published_at="2026-01-11T12:00:00Z",
    )
    vault.record_insights_snapshot(
        platform="business_suite",
        entity_name="Demo Page",
        followers=1200,
        reach=8500,
        impressions=14200,
        engagements=640,
        ad_spend_usd=25.5,
    )

    hits = vault.search("launch")
    assert len(hits) == 2
    assert {h["platform"] for h in hits} == {"messenger", "threads"}

    rules = vault.list_watch_rules()
    assert rules[0]["hits_count"] >= 2

    # Export SHA-256 verified bundle
    bundle = vault.export_archive_bundle(output_dir=tmp_path / "exports", label="unit-test")
    assert bundle["status"] == "exported"
    manifest = json.loads(Path(bundle["manifest_path"]).read_text(encoding="utf-8"))
    assert manifest["counts"]["messages"] == 1
    assert manifest["counts"]["posts"] == 1
    for fentry in manifest["files"]:
        fp = Path(bundle["bundle_dir"]) / fentry["name"]
        assert hashlib.sha256(fp.read_bytes()).hexdigest() == fentry["sha256"]


def test_offline_meta_export_importer_and_mojibake(tmp_path: Path) -> None:
    # Verify Meta Latin-1 UTF-8 mojibake repair
    broken = "It\u00e2\u0080\u0099s a sunny day \u00f0\u009f\u0098\u0080"
    assert fix_meta_mojibake(broken) == "It\u2019s a sunny day \U0001f600"

    vault = MetaVault(db_path=tmp_path / "vault" / "meta.db", config_dir=tmp_path / "state")
    zip_path = tmp_path / "meta_export.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(
            "messages/inbox/friend_1/message_1.json",
            json.dumps(
                {
                    "title": "Alex Rivera",
                    "participants": [{"name": "Alex Rivera"}, {"name": "Taylor Kim"}],
                    "messages": [
                        {"sender_name": "Alex Rivera", "timestamp_ms": 1700000000000, "content": broken}
                    ],
                }
            ),
        )
        zf.writestr(
            "instagram/content/reels.json",
            json.dumps(
                {
                    "ig_reels_media": [
                        {"media": [{"title": "Behind the scenes reel", "uri": "media/reel1.mp4", "creation_timestamp": 1700001000}]}
                    ]
                }
            ),
        )
        zf.writestr(
            "threads/threads_and_replies.json",
            json.dumps(
                {
                    "text_post_app_text_posts": [
                        {"media": [{"title": "Hello from Threads archive!", "creation_timestamp": 1700002000}]}
                    ]
                }
            ),
        )
        zf.writestr(
            "WhatsApp Chat with Jordan.txt",
            "[1/12/26, 9:15:00 AM] Jordan: See you at the studio!\n[1/12/26, 9:16:00 AM] Sam: On my way!\n",
        )

    res = import_meta_export(vault, zip_path)
    assert res["status"] == "imported"
    assert res["totals"]["conversations"] == 2
    assert res["totals"]["messages"] == 3
    assert res["totals"]["posts"] == 2
    assert len(vault.search("sunny")) == 1
    assert len(vault.search("studio")) == 1


def test_graph_and_browser_dry_run_safety(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = MetaVault(db_path=tmp_path / "vault" / "meta.db", config_dir=cfg)
    graph = MetaGraphClient(vault=vault, config_dir=cfg)
    browser = MetaBrowserController(vault=vault, config_dir=cfg)

    preview = graph.publish_post(
        platform="facebook",
        account_id="facebook:demo",
        body="Hello Facebook Page!",
        dry_run=True,
    )
    assert preview["status"] == "dry_run_preview"
    assert preview["draft_id"].startswith("drf_")

    with pytest.raises(PolicyViolationError):
        graph.publish_post(
            platform="facebook",
            account_id="facebook:demo",
            body="Unconfirmed post",
            dry_run=False,
            confirm=False,
        )

    dm_prev = browser.send_browser_message(
        platform="messenger",
        recipient_or_thread="Jane Doe",
        body="Checking in!",
        dry_run=True,
    )
    assert dm_prev["status"] == "dry_run_preview"

    # Strict read-only mode blocks even confirmed live mutations
    save_policy(MetaPolicy(read_only_mode=True), cfg, from_cli=True)
    with pytest.raises(PolicyViolationError):
        browser.send_browser_message(
            platform="whatsapp",
            recipient_or_thread="Jane Doe",
            body="Blocked in read-only mode",
            dry_run=False,
            confirm=True,
        )


def test_hosting_and_live_dashboard_endpoints(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    st = get_hosting_status(cfg)
    assert st["mode"] == "local_only"

    lan = enable_intranet(cfg)
    assert lan["mode"] == "intranet"
    assert lan["token_configured"] is True
    ok_lan, _ = authorize_request("192.168.1.50", {}, cfg)
    assert ok_lan is False

    rot = rotate_token(cfg)
    assert rot["token_preview"] != lan["token_preview"]
    off = disable_intranet(cfg)
    assert off["mode"] == "local_only"

    httpd, actual_port = serve_dashboard(
        port=0,
        state_dir=cfg,
        vault_path=tmp_path / "vault" / "meta.db",
        blocking=False,
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{actual_port}/api/v1/health", timeout=3) as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"
            assert health["service"] == "roshi-meta-mcp"

        with opener.open(f"http://127.0.0.1:{actual_port}/api/v1/status", timeout=3) as resp:
            status = json.loads(resp.read().decode("utf-8"))
            assert "facebook" in status["platforms"]
            assert "instagram" in status["platforms"]
            assert "whatsapp" in status["platforms"]
            assert "business_suite" in status["platforms"]

        with opener.open(f"http://127.0.0.1:{actual_port}/manifest.webmanifest", timeout=3) as resp:
            manifest = json.loads(resp.read().decode("utf-8"))
            assert manifest["name"] == "Roshi's Meta Studio"

        with opener.open(f"http://127.0.0.1:{actual_port}/assets/logo.png", timeout=3) as resp:
            assert resp.status == 200
            assert len(resp.read()) > 1000

        with opener.open(f"http://127.0.0.1:{actual_port}/assets/mokugyo.png", timeout=3) as resp:
            assert resp.status == 200
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_browser_publish_dry_run_and_schedule_validation(tmp_path: Path) -> None:
    from datetime import datetime, timedelta
    from meta_mcp.live_browser import parse_schedule_datetime

    cfg = tmp_path / "state"
    vault = MetaVault(db_path=tmp_path / "vault" / "meta.db", config_dir=cfg)
    ctrl = MetaBrowserController(vault=vault, config_dir=cfg)

    fake_vid = tmp_path / "demo_showdown.mp4"
    fake_vid.write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 1024)

    future_dt = (datetime.now().astimezone() + timedelta(days=2)).replace(hour=10, minute=0, second=0, microsecond=0)
    parsed = parse_schedule_datetime(future_dt.isoformat())
    assert parsed["fb_time"] == "10:00 AM"
    assert str(future_dt.year) in parsed["fb_date"]

    # Past schedule must be rejected
    with pytest.raises(ValueError):
        parse_schedule_datetime("2020-01-01 10:00")

    # Dry-run preview succeeds and stages draft in vault
    preview = ctrl.publish_browser_post(
        platform="facebook",
        body="Synthetic KEMPO Showdown test post",
        media_paths=[str(fake_vid)],
        schedule_at=future_dt.isoformat(),
        dry_run=True,
        confirm=False,
    )
    assert preview["status"] == "dry_run_preview"
    assert preview["requires_confirmation"] is True
    assert preview["preview"]["media"][0]["kind"] == "video"
    assert preview["preview"]["schedule"]["fb_time"] == "10:00 AM"
    assert len(vault.list_drafts(platform="facebook")) == 1

    # Unconfirmed live publish raises PolicyViolationError
    with pytest.raises(PolicyViolationError):
        ctrl.publish_browser_post(
            platform="facebook",
            body="Unconfirmed live attempt",
            dry_run=False,
            confirm=False,
        )
