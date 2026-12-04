"""Minimal, stdlib-only internationalization (i18n) support for ToxicVPN."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Mapping, Optional

SUPPORTED_LANGUAGES = ("pl", "en")
VALID_PREFS = ("auto", "pl", "en")
DEFAULT_PREFS_PATH = Path.home() / ".config" / "toxicvpn" / "ui.json"
LOCALES_DIR = Path(__file__).resolve().parent.parent / "locales"

_current_lang: str = "en"
_catalogs: dict[str, dict[str, str]] = {}


def _load_catalog(lang: str) -> dict[str, str]:
    """Load a locale JSON file from disk with simple in-memory caching."""
    if lang not in SUPPORTED_LANGUAGES:
        lang = "en"
    if lang in _catalogs:
        return _catalogs[lang]
    path = LOCALES_DIR / f"{lang}.json"
    if not path.is_file():
        _catalogs[lang] = {}
        return _catalogs[lang]
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        data = {}
    _catalogs[lang] = {str(k): str(v) for k, v in data.items()}
    return _catalogs[lang]


def detect_system_language(env: Optional[Mapping[str, str]] = None) -> str:
    """Detect preferred UI language ('pl' or 'en') from environment variables."""
    source = os.environ if env is None else env
    for var in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        raw = str(source.get(var, "") or "").strip()
        if not raw:
            continue
        # LANGUAGE can be colon-separated list like "pl_PL:en_US"
        first = raw.split(":", 1)[0].strip().lower()
        if first in ("c", "posix"):
            continue
        if first.startswith("pl"):
            return "pl"
        if first.startswith("en"):
            return "en"
        # Any other explicit non-C locale falls back to English
        return "en"
    return "en"


def load_language_pref(prefs_path: Optional[Path] = None) -> str:
    """Load user language preference ('auto', 'pl', or 'en') from ui.json."""
    target = DEFAULT_PREFS_PATH if prefs_path is None else Path(prefs_path)
    if not target.is_file():
        return "auto"
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "auto"
    if not isinstance(data, dict):
        return "auto"
    pref = str(data.get("language", "auto") or "auto").strip().lower()
    return pref if pref in VALID_PREFS else "auto"


def save_language_pref(lang: str, prefs_path: Optional[Path] = None) -> None:
    """Persist user language preference ('auto', 'pl', or 'en') to ui.json."""
    normalized = str(lang or "").strip().lower()
    if normalized not in VALID_PREFS:
        raise ValueError(f"Unsupported language preference: {lang!r}")
    target = DEFAULT_PREFS_PATH if prefs_path is None else Path(prefs_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    existing: dict[str, Any] = {}
    if target.is_file():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, ValueError):
            existing = {}
    existing["language"] = normalized
    target.write_text(
        json.dumps(existing, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def set_language(lang: str) -> str:
    """Activate a concrete language ('pl' or 'en') and return the active code."""
    global _current_lang
    normalized = str(lang or "").strip().lower()
    if normalized not in SUPPORTED_LANGUAGES:
        normalized = "en"
    _current_lang = normalized
    _load_catalog(normalized)
    if normalized != "en":
        _load_catalog("en")
    return _current_lang


def get_language() -> str:
    """Return the currently active language code ('pl' or 'en')."""
    return _current_lang


def init_i18n(
    lang_pref: Optional[str] = None,
    prefs_path: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Initialize active language from explicit pref, ui.json, or system locale."""
    pref = (
        load_language_pref(prefs_path)
        if lang_pref is None
        else str(lang_pref).strip().lower()
    )
    if pref not in VALID_PREFS:
        pref = "auto"
    resolved = detect_system_language(env) if pref == "auto" else pref
    return set_language(resolved)


def t(key: str, **kwargs: Any) -> str:
    """Translate a message key using the active language with English fallback."""
    catalog = _load_catalog(_current_lang)
    template = catalog.get(key)
    if template is None and _current_lang != "en":
        template = _load_catalog("en").get(key)
    if template is None:
        return key
    if kwargs:
        try:
            return template.format(**kwargs)
        except (KeyError, ValueError):
            return template
    return template


def translate_error(error_code: Optional[str], fallback_message: str = "") -> str:
    """Translate a helper error code ('error.<CODE>') with safe fallback."""
    code = str(error_code or "").strip()
    detail = str(fallback_message or "").strip()
    if code:
        key = f"error.{code}"
        catalog = _load_catalog(_current_lang)
        translated = catalog.get(key)
        if translated is None:
            translated = _load_catalog("en").get(key)
        if translated is not None:
            if code == "INVALID_ARGS" and detail and detail != translated:
                return f"{translated} ({detail})"
            return translated
    if detail:
        return detail
    if code:
        return code
    return t("error.UNKNOWN")
