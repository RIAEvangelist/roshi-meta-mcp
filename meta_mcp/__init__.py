"""Roshi's Meta MCP — 100% Local-First Unified Meta Suite Integration (Facebook, Messenger, Instagram, Threads, WhatsApp Web & Meta Business Suite)."""

from __future__ import annotations

__version__ = "0.1.0"
SERVICE_ID = "roshi-meta-mcp"
SERVICE_NAME = "Roshi's Meta MCP"
CANONICAL_HOSTNAME = "roshi.meta.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}"
DEFAULT_DASHBOARD_PORT = 8806
DEFAULT_MCP_HTTP_PORT = 8906

SUPPORTED_PLATFORMS: tuple[str, ...] = (
    "facebook",
    "messenger",
    "instagram",
    "threads",
    "whatsapp",
    "business_suite",
)

PLATFORM_META: dict[str, dict[str, str]] = {
    "facebook": {
        "label": "Facebook",
        "web_url": "https://www.facebook.com/",
        "domain": "facebook.com",
        "accent": "#1877f2",
    },
    "messenger": {
        "label": "Messenger",
        "web_url": "https://www.messenger.com/",
        "domain": "messenger.com",
        "accent": "#0099ff",
    },
    "instagram": {
        "label": "Instagram",
        "web_url": "https://www.instagram.com/",
        "domain": "instagram.com",
        "accent": "#e1306c",
    },
    "threads": {
        "label": "Threads",
        "web_url": "https://www.threads.net/",
        "domain": "threads.net",
        "accent": "#f8fafc",
    },
    "whatsapp": {
        "label": "WhatsApp Web",
        "web_url": "https://web.whatsapp.com/",
        "domain": "web.whatsapp.com",
        "accent": "#25d366",
    },
    "business_suite": {
        "label": "Meta Business Suite",
        "web_url": "https://business.facebook.com/",
        "domain": "business.facebook.com",
        "accent": "#38bdf8",
    },
}
