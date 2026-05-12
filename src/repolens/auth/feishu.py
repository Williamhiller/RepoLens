"""Feishu identity mapping for RepoLens."""

from __future__ import annotations

from typing import Any
import json

from repolens.auth.models import AuthUser
from repolens.auth.tokens import mask_phone
from repolens.config import AuthConfig


def normalize_feishu_profile(payload: dict[str, Any], auth_config: AuthConfig) -> dict[str, Any]:
    """Project a Feishu user profile into locally stored fields."""
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    collect = set(auth_config.collect_fields)
    phone_value = _first_non_empty(data, "mobile", "phone")
    if auth_config.phone_storage == "masked":
        phone_value = mask_phone(phone_value)
    elif auth_config.phone_storage == "disabled":
        phone_value = None

    return {
        "provider": "feishu",
        "provider_user_id": _required_non_empty(data, "open_id", "union_id", "user_id"),
        "name": _maybe_collect(collect, "name", _first_non_empty(data, "name", "en_name")),
        "email": _maybe_collect(collect, "email", _first_non_empty(data, "email", "enterprise_email")),
        "avatar_url": _maybe_collect(collect, "avatar_url", _first_non_empty(data, "avatar_url", "avatar_thumb")),
        "phone": _maybe_collect(collect, "phone", phone_value),
        "tenant_key": _first_non_empty(data, "tenant_key", "tenantKey"),
        "raw_profile_json": json.dumps(data, ensure_ascii=False, sort_keys=True),
    }


def explain_stored_fields(auth_config: AuthConfig) -> dict[str, Any]:
    """Return the effective storage policy for identity attributes."""
    return {
        "collect_fields": list(auth_config.collect_fields),
        "phone_storage": auth_config.phone_storage,
        "stores_phone": auth_config.phone_storage != "disabled" and "phone" in set(auth_config.collect_fields),
    }


def _required_non_empty(data: dict[str, Any], *keys: str) -> str:
    value = _first_non_empty(data, *keys)
    if not value:
        raise ValueError("Feishu profile did not contain a stable user id.")
    return value


def _first_non_empty(data: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = data.get(key)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return None


def _maybe_collect(collect: set[str], field_name: str, value: str | None) -> str | None:
    return value if field_name in collect else None
