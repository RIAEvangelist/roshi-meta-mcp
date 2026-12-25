"""Phase 3 WAI-ARIA 1.2 + Auto-Locale regression checks for site/, Meta Studio, and LAN gate."""

from __future__ import annotations

import urllib.request
from pathlib import Path

import pytest

from meta_mcp.dashboard import _render_dashboard_html, serve_dashboard
from meta_mcp.lan_share import render_lan_signin_gate_html

REPO_ROOT = Path(__file__).resolve().parents[1]
SITE_DIR = REPO_ROOT / "site"
HTML_PAGES = ["index.html", "platforms.html", "tools.html", "security.html"]
LOCALES = ["en", "es", "fr", "de", "ja", "ko", "zh", "ar", "pt", "hi"]


def test_site_pages_have_wai_aria_and_i18n() -> None:
    for page_name in HTML_PAGES:
        text = (SITE_DIR / page_name).read_text(encoding="utf-8")
        assert '<html lang="en" dir="ltr">' in text, f"{page_name} missing html lang/dir"
        assert 'class="skip-link" href="#main-content"' in text, f"{page_name} missing skip link"
        assert '<header class="nav" role="banner">' in text, f"{page_name} missing banner"
        assert '<nav class="nav-actions" aria-label="Primary navigation">' in text, f"{page_name} missing nav"
        assert '<main id="main-content" class="wrap" tabindex="-1">' in text, f"{page_name} missing main landmark"
        assert 'id="site-live-status"' in text and 'aria-live="polite"' in text, f"{page_name} missing live region"
        assert '<footer role="contentinfo">' in text, f"{page_name} missing contentinfo"
        assert 'id="site-lang-select"' in text, f"{page_name} missing language selector"
        assert 'id="nav-toggle"' in text and 'aria-controls="nav-links"' in text, f"{page_name} missing nav toggle"
        assert '<script src="i18n.js" defer></script>' in text, f"{page_name} missing deferred i18n.js"
        for loc in LOCALES:
            assert f'value="{loc}"' in text, f"{page_name} missing locale option {loc}"

    tools_text = (SITE_DIR / "tools.html").read_text(encoding="utf-8")
    assert 'class="table-wrap"' in tools_text
    assert "<caption" in tools_text
    assert '<th scope="col">' in tools_text

    platforms_text = (SITE_DIR / "platforms.html").read_text(encoding="utf-8")
    assert "`graph.threads.net`" not in platforms_text
    assert "<code>graph.threads.net</code>" in platforms_text


def test_site_style_and_i18n_js_contracts() -> None:
    css = (SITE_DIR / "style.css").read_text(encoding="utf-8")
    assert ".skip-link" in css
    assert ":focus-visible" in css
    assert ".table-wrap" in css
    assert "@media (max-width: 760px)" in css
    assert "@media (prefers-reduced-motion: reduce)" in css

    js = (SITE_DIR / "i18n.js").read_text(encoding="utf-8")
    assert "Intl.Locale" in js
    assert "navigator.languages" in js
    assert '"rtl"' in js
    for loc in LOCALES:
        assert f"    {loc}: {{" in js, f"i18n.js missing dictionary {loc}"


def test_studio_html_has_wai_aria_and_auto_locale(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin-root"))
    monkeypatch.setenv("ROSHI_META_HOME", str(tmp_path / "meta-home"))
    monkeypatch.setenv("ROSHI_SERVER_MANAGER_HOME", str(tmp_path / "sm-home"))
    monkeypatch.setenv("ROSHI_SERVER_MANAGER_AUTO_REGISTER", "0")

    studio_html = _render_dashboard_html()
    assert '<html lang="en" dir="ltr">' in studio_html
    assert 'class="skip-link" href="#mainStage"' in studio_html
    assert '<header class="topbar" role="banner">' in studio_html
    assert 'id="studioLangSelect"' in studio_html
    assert 'id="studioTabs"' in studio_html and 'role="tablist"' in studio_html
    assert 'id="installModal"' in studio_html and 'role="dialog"' in studio_html
    assert 'aria-modal="true"' in studio_html and 'aria-labelledby="installModalTitle"' in studio_html
    assert ":focus-visible" in studio_html
    assert "@media (max-width: 960px)" in studio_html
    assert "@media (prefers-reduced-motion: reduce)" in studio_html
    assert "Intl.Locale" in studio_html
    assert "navigator.languages" in studio_html
    for tab in ["overview", "inbox", "posts", "insights", "drafts", "connect", "privacy", "hosting"]:
        assert f'id="tab-btn-{tab}"' in studio_html
    for loc in LOCALES:
        assert f'value="{loc}"' in studio_html

    httpd, port = serve_dashboard(
        port=0,
        state_dir=tmp_path / "state",
        vault_path=tmp_path / "vault" / "meta_vault.db",
        blocking=False,
    )
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert 'id="studioLangSelect"' in body
            assert 'id="studioTabs"' in body
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_lan_gate_html_has_wai_aria_and_auto_locale() -> None:
    gate_html = render_lan_signin_gate_html(
        "Roshi's Meta Studio",
        canonical_hostname="roshi.meta.local",
    ).decode("utf-8")
    assert '<html lang="en" dir="ltr">' in gate_html
    assert 'class="skip-link" href="#main-gate"' in gate_html
    assert '<main id="main-gate"' in gate_html
    assert '<label class="sr-only" for="tok-input"' in gate_html
    assert 'id="err-box" role="alert" aria-live="polite"' in gate_html
    assert 'id="status-msg" role="status" aria-live="polite"' in gate_html
    assert 'id="gate-lang-select"' in gate_html
    assert ":focus-visible" in gate_html
    assert "@media (prefers-reduced-motion: reduce)" in gate_html
    assert "Intl.Locale" in gate_html
    assert "navigator.languages" in gate_html
    for loc in LOCALES:
        assert f'value="{loc}"' in gate_html
