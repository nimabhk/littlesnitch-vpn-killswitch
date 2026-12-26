"""Fail-fast Hermes pre_llm_call guard when Little Snitch profile is `No VPN`."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

_STATE_FILE = Path(
    os.environ.get("LS_VPN_STATE_FILE", "~/.local/state/ls-vpn-sync/current_profile")
).expanduser()

_DEFAULT_OFFLINE_EXACT = frozenset({"offline-local"})

_DEFAULT_OFFLINE_PREFIXES = (
    "local/",
    "local-",
    "selfhosted/",
    "selfhosted-",
    "ollama/",
    "lmstudio/",
    "mlx/",
    "sdwebui/",
    "local-device/",
)

_MSG_EN = (
    "Little Snitch profile is currently 'No VPN', so outbound access for online model "
    "'{model}' has been blocked to prevent IP leaks and account lockouts. "
    "Reconnect your VPN or switch manually to an offline/local model (e.g. 'offline-local')."
)

_MSG_FA = (
    "پروفایل Little Snitch هم‌اکنون روی «No VPN» است و دسترسی اینترنتی برای مدل آنلاین «{model}» "
    "برای جلوگیری از نشت IP و مسدودسازی اکانت متوقف شده است. "
    "لطفاً VPN را متصل کنید یا به‌صورت دستی به مدل آفلاین «offline-local» سوییچ کنید."
)


def _split_csv_env(name: str) -> tuple[str, ...]:
    raw = os.environ.get(name, "")
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


def _is_offline_model(model: str) -> bool:
    m = (model or "").strip().lower()
    if not m:
        return False
    extra_exact = frozenset(_split_csv_env("LS_VPN_OFFLINE_MODELS"))
    extra_prefixes = _split_csv_env("LS_VPN_OFFLINE_PREFIXES")
    if m in _DEFAULT_OFFLINE_EXACT or m in extra_exact:
        return True
    return m.startswith(_DEFAULT_OFFLINE_PREFIXES) or (
        bool(extra_prefixes) and m.startswith(extra_prefixes)
    )


def _read_current_profile() -> str:
    try:
        return _STATE_FILE.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""


def _format_block_message(model: str) -> str:
    custom = os.environ.get("LS_VPN_BLOCK_MESSAGE", "").strip()
    if custom:
        return custom.format(model=model)
    lang = os.environ.get("LS_VPN_FAIL_FAST_LANG", "en").strip().lower()
    template = _MSG_FA if lang == "fa" else _MSG_EN
    return template.format(model=model)


def _on_pre_llm_call(model: str = "", **_: Any) -> Optional[dict[str, str]]:
    if _is_offline_model(model):
        return None
    profile_off = os.environ.get("LS_PROFILE_OFF", "No VPN").strip() or "No VPN"
    profile = _read_current_profile()
    if profile != profile_off:
        return None
    return {
        "action": "block",
        "message": _format_block_message(model),
    }


def register(ctx: Any) -> None:
    ctx.register_hook("pre_llm_call", _on_pre_llm_call)
