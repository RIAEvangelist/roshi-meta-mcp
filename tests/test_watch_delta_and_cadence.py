"""Zero-PII tests for cheap delta probing, Emissary cadence registration, and auto_star/auto_unstar hooks."""

from __future__ import annotations

import inspect
import json
from pathlib import Path
from typing import Any

from meta_mcp import cli, roshi_ecosystem, server, watch_delta
from meta_mcp.policy import MetaPolicy, save_policy
from meta_mcp.vault import MetaVault

EMISSARY_REQUIRED_KEYS = {
    "status",
    "checked_at",
    "elapsed_seconds",
    "checked_items",
    "skipped_items",
    "changed_items",
    "unseen_incoming",
    "unseen_ids",
    "any_changed",
    "new_activity",
    "errors",
}


def _make_vault(tmp_path: Path) -> MetaVault:
    cfg = tmp_path / "state"
    cfg.mkdir(parents=True, exist_ok=True)
    return MetaVault(db_path=tmp_path / "vault" / "meta.db", config_dir=cfg)


def test_delta_hashing_and_diff_skip_unchanged() -> None:
    h1 = watch_delta.compute_delta_hash("Hello from thread 2m ago Active now")
    h2 = watch_delta.compute_delta_hash("Hello from thread 14 mins ago Just now")
    assert len(h1) == 16
    assert h1 == h2

    h3 = watch_delta.compute_delta_hash("Completely different update")
    assert h3 != h1

    prev = {"a": {"hash": h1}, "b": {"hash": h3}, "old": {"hash": "0000000000000000"}}
    curr = {"a": {"hash": h1}, "b": {"hash": "1111111111111111"}, "c": {"hash": h3}}
    diff = watch_delta.diff_delta_snapshots(prev, curr)
    assert diff["skipped_items"] == ["a"]
    assert diff["changed_items"] == ["b", "c"]
    assert diff["added_items"] == ["c"]
    assert diff["modified_items"] == ["b"]
    assert diff["removed_items"] == ["old"]
    assert diff["any_changed"] is True
    assert diff["new_activity"] is True


def test_vault_delta_probe_lifecycle_and_privacy(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    save_policy(MetaPolicy(ignored_contacts=["Blocked Person"]), vault.config_dir)

    vault.upsert_conversation(
        platform="messenger",
        conversation_id="conv_demo_1",
        account_id="acct_demo",
        title="Demo Thread",
        last_message_at="2026-12-20T10:00:00Z",
        last_snippet="First ping",
    )
    vault.upsert_post(
        platform="threads",
        account_id="acct_demo",
        external_post_id="p_1",
        author_name="Alex Example",
        title="Demo Post",
        body="Initial synthetic post",
    )
    vault.upsert_comment(
        platform="threads",
        account_id="acct_demo",
        external_comment_id="c_ignored",
        author_name="Blocked Person",
        body="Should be hidden by privacy policy",
    )

    first = vault.delta_probe_vault(account_id="acct_demo")
    assert EMISSARY_REQUIRED_KEYS.issubset(first.keys())
    assert first["status"] == "ok"
    assert first["any_changed"] is True
    assert first["new_activity"] is True
    assert "conv:conv_demo_1" in first["changed_items"]
    assert all("Blocked Person" not in json.dumps(item) for item in first["unseen_incoming"])
    assert first["errors"] == []

    second = vault.delta_probe_vault(account_id="acct_demo")
    assert second["status"] == "ok"
    assert second["any_changed"] is False
    assert second["new_activity"] is False
    assert second["changed_items"] == []
    assert second["unseen_incoming"] == []
    assert second["unseen_ids"] == []
    assert set(second["skipped_items"]) == set(first["checked_items"])

    vault.upsert_conversation(
        platform="messenger",
        conversation_id="conv_demo_1",
        account_id="acct_demo",
        title="Demo Thread",
        last_message_at="2026-12-20T10:05:00Z",
        last_snippet="Updated reply arrived",
    )
    third = vault.delta_probe_vault(account_id="acct_demo")
    assert third["any_changed"] is True
    assert third["changed_items"] == ["conv:conv_demo_1"]
    assert len(third["skipped_items"]) == 1
    assert third["unseen_ids"] == ["conv:conv_demo_1"]


def test_emissary_registration_online_and_offline(monkeypatch: Any) -> None:
    assert roshi_ecosystem.CANONICAL_HOSTNAMES["roshi-emissary-mcp"] == "roshi.emissary.local"
    assert roshi_ecosystem._INTERNAL_FALLBACK_PORTS["roshi.emissary.local"] == 8810
    assert "roshi.emissary.local" in roshi_ecosystem.EMISSARY_URL

    # Offline graceful degradation
    monkeypatch.setattr(roshi_ecosystem, "_http_json", lambda *a, **k: None)
    off = watch_delta.maybe_register_emissary_cadence(True, account="acct_demo", target="threads", rule_name="Replies")
    assert off["requested"] is True
    assert off["registered"] is False
    assert off["emissary_online"] is False
    assert off["opted_out_ok"] is True
    assert "meta_mcp.cli" in off["probe_command"]
    assert "watch" in off["probe_command"] and "probe" in off["probe_command"]

    # Online mocked registration
    captured: list[tuple[str, str, dict[str, Any] | None]] = []

    def fake_http(method: str, url: str, payload: dict[str, Any] | None = None, timeout: float = 0.7) -> dict[str, Any]:
        captured.append((method, url, payload))
        if url.endswith("/api/v1/health"):
            return {"status": "ok"}
        return {"status": "configured", "channel": "meta", "emancipated_agent": True, "polling_allowed": True}

    monkeypatch.setattr(roshi_ecosystem, "_http_json", fake_http)
    on = watch_delta.maybe_register_emissary_cadence(
        {"baseline_seconds": 1800},
        account="acct_demo",
        target="threads",
        rule_name="Replies",
    )
    assert on["registered"] is True
    assert on["emissary_online"] is True
    assert on["polling_allowed"] is True
    post_call = next(c for c in captured if c[0] == "POST")
    assert post_call[1].endswith("/api/v1/cadence/channel")
    assert post_call[2] is not None
    assert post_call[2]["channel"] == "meta"
    assert post_call[2]["baseline_seconds"] == 1800
    assert "probe" in post_call[2]["probe_command"]


def test_auto_star_preservation_refcount_and_toggle_repersist(tmp_path: Path, monkeypatch: Any) -> None:
    vault = _make_vault(tmp_path)
    stars: dict[str, bool] = {"conv-pre": True, "conv-shared": False}
    calls: list[tuple[str, str, bool | None]] = []

    def fake_cs(method: str, payload: dict[str, Any], **_: Any) -> dict[str, Any]:
        cid = str(payload["conversationId"])
        if method == "GetConversation":
            calls.append((method, cid, None))
            return {"annotations": {"starred": stars.get(cid, False)}}
        new_val = bool((payload.get("annotations") or {}).get("starred"))
        stars[cid] = new_val
        calls.append((method, cid, new_val))
        return {"ok": True}

    monkeypatch.setattr(watch_delta, "_call_conversation_service", fake_cs)

    # Pre-existing star must never be cleared on toggle off or delete.
    r_pre = vault.add_watch_rule(name="Pre-starred", auto_star=True, conversation_id="conv-pre")
    assert r_pre["autoStar"]["wasAlreadyStarred"] is True
    assert r_pre["autoStar"]["autoStarred"] is False
    vault.toggle_watch_rule(r_pre["rule_id"], False)
    assert stars["conv-pre"] is True
    vault.delete_watch_rule(r_pre["rule_id"])
    assert stars["conv-pre"] is True

    # Shared conversation refcounting across two enabled rules.
    r1 = vault.add_watch_rule(name="Shared 1", auto_star=True, conversation_id="conv-shared")
    r2 = vault.add_watch_rule(name="Shared 2", auto_star=True, conversation_id="conv-shared")
    assert stars["conv-shared"] is True
    assert r1["autoStar"]["autoStarred"] is True
    assert r2["autoStar"]["wasAlreadyStarred"] is True

    # Disable r1 while r2 is still enabled -> stays starred
    vault.toggle_watch_rule(r1["rule_id"], False)
    assert stars["conv-shared"] is True

    # Re-enable r1, delete r2 -> r1 still holds the star
    vault.toggle_watch_rule(r1["rule_id"], True)
    vault.delete_watch_rule(r2["rule_id"])
    assert stars["conv-shared"] is True

    # Toggle r1 off -> last enabled owner gone -> unstarred & re-persisted
    vault.toggle_watch_rule(r1["rule_id"], False)
    assert stars["conv-shared"] is False
    persisted = next(r for r in vault.list_watch_rules() if r["rule_id"] == r1["rule_id"])
    assert persisted["autoStar"]["status"] == "unstarred"
    assert persisted["autoStar"]["autoStarred"] is False

    # Toggle r1 back on -> re-starred & re-persisted
    vault.toggle_watch_rule(r1["rule_id"], True)
    assert stars["conv-shared"] is True
    persisted_on = next(r for r in vault.list_watch_rules() if r["rule_id"] == r1["rule_id"])
    assert persisted_on["autoStar"]["status"] == "starred"
    assert persisted_on["autoStar"]["autoStarred"] is True

    # Delete last owner r1 -> unstarred
    vault.delete_watch_rule(r1["rule_id"])
    assert stars["conv-shared"] is False

    # Outside Antigravity degrades gracefully
    monkeypatch.delenv("ANTIGRAVITY_LS_ADDRESS", raising=False)
    monkeypatch.delenv("ANTIGRAVITY_CSRF_TOKEN", raising=False)
    monkeypatch.setattr(watch_delta, "_call_conversation_service", lambda *a, **k: None)
    assert watch_delta.maybe_star_conversation("conv-x")["status"] == "skipped"


def test_cli_watch_probe_and_mcp_tool_signature(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    parser = cli.build_parser()
    ns = parser.parse_args(["watch", "probe", "--account-id", "acct_demo", "--platform", "threads", "--limit", "10", "--force"])
    assert ns.cmd == "watch"
    assert ns.action == "probe"
    assert ns.account_id == "acct_demo"
    assert ns.platform == "threads"
    assert ns.limit == 10
    assert ns.force is True

    sig = inspect.signature(server.manage_watch_rules)
    for param in ("cadence", "auto_star", "conversation_id", "limit", "force"):
        assert param in sig.parameters

    vault = _make_vault(tmp_path)
    monkeypatch.setattr(server, "_VAULT", vault)
    payload = json.loads(server.manage_watch_rules(action="delta_probe", platform="threads", limit=5))
    assert EMISSARY_REQUIRED_KEYS.issubset(payload.keys())
    assert payload["status"] == "ok"
    assert payload["any_changed"] is False

    monkeypatch.setattr(cli, "MetaVault", lambda: vault)
    assert cli.main(["watch", "probe", "--platform", "threads"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["status"] == "ok"
