"""Shared pytest fixtures for ZeroNoise v2 tests."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import pytest

from zeronoise.adapters.dpapi_secrets import BaseSecretBackend
from zeronoise.config import BASE_DIR, EnvOverrides


class InMemorySecretBackend(BaseSecretBackend):
    """Test-only in-memory secret store (never ships in production code)."""

    backend_name = "memory_test"

    def __init__(self) -> None:
        self._data: dict[str, str] = {}

    def read(self, name: str) -> str | None:
        return self._data.get(name)

    def write(self, name: str, value: str) -> None:
        self._data[name] = value

    def delete(self, name: str) -> None:
        self._data.pop(name, None)


@pytest.fixture()
def tmp_env(tmp_path: Path) -> EnvOverrides:
    data_dir = tmp_path / "data"
    return EnvOverrides(
        data_dir=data_dir,
        config_dir=BASE_DIR / "config",
        db_path=data_dir / "zeronoise.db",
        user_config_path=data_dir / "config.json",
        api_token="test-local-token-123",
        allowed_extension_ids="abcdefabcdefabcdefabcdefabcdefab",
    )


def make_cluster_vector(cluster: str, angle_offset: float = 0.0, dim: int = 256) -> list[float]:
    vec = [0.0] * dim
    if cluster == "noise":
        base_idx = 0
    elif cluster == "tech":
        base_idx = 64
    elif cluster == "neutral":
        base_idx = 128
    else:
        base_idx = 192

    vec[base_idx] = math.cos(angle_offset)
    vec[base_idx + 1] = math.sin(angle_offset)
    vec[base_idx + 2] = 0.15
    norm = math.sqrt(sum(x * x for x in vec))
    return [x / norm for x in vec]


def text_to_cluster_vector(text: str, dim: int = 256) -> list[float]:
    low = (text or "").lower()
    if any(
        w in low
        for w in (
            "категория:",
            "скандал",
            "шок",
            "реклама",
            "промокод",
            "новости",
            "политик",
            "кликбейт",
            "shorts",
            "казино",
            "скидк",
            "спонсор",
        )
    ):
        offset = (sum(ord(c) for c in low) % 7) * 0.03
        return make_cluster_vector("noise", offset, dim=dim)
    if any(
        w in low
        for w in (
            "тема:",
            "python",
            "fastapi",
            "компилятор",
            "архитектур",
            "инженер",
            "код",
            "программир",
            "наук",
            "обучен",
            "алгоритм",
        )
    ):
        offset = (sum(ord(c) for c in low) % 7) * 0.03
        return make_cluster_vector("tech", offset, dim=dim)
    return make_cluster_vector("neutral", (sum(ord(c) for c in low) % 5) * 0.08, dim=dim)


def extract_texts_from_google_embed(body: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for req in body.get("requests", []):
        parts = req.get("content", {}).get("parts", [])
        out.append(" ".join(p.get("text", "") for p in parts))
    return out
