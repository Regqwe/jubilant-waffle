"""Lightweight local ONNX embedding model (BaseEmbeddingModel) for sub-10ms offline RU+EN semantic filtering."""

from __future__ import annotations

import asyncio
import importlib.util
import os
from pathlib import Path
import threading
import time
from typing import Any

import httpx

from zeronoise.adapters.models.base import BaseEmbeddingModel
from zeronoise.core.ports import BudgetGuardPort, EmbeddingResponse, SecretManagerPort


MIN_VALID_EMBED_DIM = 64
_PREFERRED_OUTPUT_NAMES = ("sentence_embedding", "last_hidden_state", "token_embeddings", "embeddings")
_REJECTED_OUTPUT_NAMES = frozenset({"logits", "probabilities", "probs", "label"})


DEFAULT_LOCAL_EMBED_PRESETS: dict[str, dict[str, Any]] = {
    "rubert-tiny2": {
        "repo": "cointegrated/rubert-tiny2",
        "dim": 312,
        "max_length": 128,
        "onnx_candidates": (
            "https://huggingface.co/TrendHD/rubert-tiny2-int8/resolve/main/onnx/rubert-tiny2-int8.onnx",
            "https://huggingface.co/KvaytG/rubert-tiny2-onnx/resolve/main/model.onnx",
            "https://huggingface.co/fissium/rubert-tiny2/resolve/main/model.onnx",
        ),
        "tokenizer_url": "https://huggingface.co/cointegrated/rubert-tiny2/resolve/main/tokenizer.json",
        "prefix_query": "",
        "prefix_passage": "",
    },
    "multilingual-e5-small": {
        "repo": "intfloat/multilingual-e5-small",
        "dim": 384,
        "max_length": 128,
        "onnx_candidates": (
            "https://huggingface.co/intfloat/multilingual-e5-small/resolve/main/onnx/model_qint8_avx512_vnni.onnx",
            "https://huggingface.co/intfloat/multilingual-e5-small/resolve/main/onnx/model.onnx",
        ),
        "tokenizer_url": "https://huggingface.co/intfloat/multilingual-e5-small/resolve/main/tokenizer.json",
        "prefix_query": "query: ",
        "prefix_passage": "passage: ",
    },
}


def validate_embedding_outputs(outputs: list[Any], *, min_dim: int = MIN_VALID_EMBED_DIM) -> tuple[int, str, int]:
    """Selects and validates an ONNX embedding output tensor, rejecting sequence classifiers (e.g. logits dim=2)."""
    if not outputs:
        raise ValueError("ONNX model has no outputs")

    def _extract_dim(shape: Any) -> int:
        if not shape or not isinstance(shape, (list, tuple)):
            return 0
        last = shape[-1]
        return int(last) if isinstance(last, int) and last > 0 else 0

    candidates: list[tuple[int, int, str, int]] = []
    rejected_summary: list[str] = []
    for idx, out in enumerate(outputs):
        name = str(getattr(out, "name", "") or f"out_{idx}")
        low = name.lower()
        shape = getattr(out, "shape", None) or []
        dim = _extract_dim(shape)
        if low in _REJECTED_OUTPUT_NAMES or "logit" in low:
            rejected_summary.append(f"{name}(shape={shape})")
            continue
        if dim > 0 and dim < min_dim:
            rejected_summary.append(f"{name}(dim={dim}<{min_dim})")
            continue
        prio = _PREFERRED_OUTPUT_NAMES.index(low) if low in _PREFERRED_OUTPUT_NAMES else len(_PREFERRED_OUTPUT_NAMES) + idx
        candidates.append((prio, idx, name, dim))

    if not candidates:
        detail = ", ".join(rejected_summary) or "no valid embedding tensor"
        raise ValueError(f"ONNX model is not a valid embedding encoder: {detail}")

    candidates.sort(key=lambda item: item[0])
    _, best_idx, best_name, best_dim = candidates[0]
    return best_idx, best_name, best_dim


def is_local_onnx_runtime_available() -> bool:
    """Checks whether optional local ONNX embedding dependencies are importable."""
    return (
        importlib.util.find_spec("onnxruntime") is not None
        and importlib.util.find_spec("tokenizers") is not None
        and importlib.util.find_spec("numpy") is not None
    )


class LocalOnnxEmbeddingModel(BaseEmbeddingModel):
    """CPU ONNX embedding adapter inheriting BaseEmbeddingModel (0 cloud tokens, ~2-8 ms/batch)."""

    provider_id = "local_onnx"
    requires_api_key = False
    is_local = True

    def __init__(
        self,
        *,
        models_root: Path,
        secret_manager: SecretManagerPort,
        preset: str = "rubert-tiny2",
        budget_guard: BudgetGuardPort | None = None,
        max_length: int = 128,
    ) -> None:
        super().__init__(secret_manager=secret_manager, budget_guard=budget_guard, max_concurrency=2)
        spec = DEFAULT_LOCAL_EMBED_PRESETS.get(preset, DEFAULT_LOCAL_EMBED_PRESETS["rubert-tiny2"])
        self.preset = preset if preset in DEFAULT_LOCAL_EMBED_PRESETS else "rubert-tiny2"
        self.repo_id = str(spec["repo"])
        self.default_dim = int(spec["dim"])
        self.max_length = max(32, min(512, int(max_length or spec["max_length"])))
        self._onnx_candidates: tuple[str, ...] = tuple(spec["onnx_candidates"])
        self._tokenizer_url: str = str(spec["tokenizer_url"])
        self._prefix_query: str = str(spec["prefix_query"])
        self._prefix_passage: str = str(spec["prefix_passage"])

        self.model_dir = Path(models_root) / self.preset
        self._load_lock = threading.Lock()
        self._session: Any = None
        self._tokenizer: Any = None
        self._input_names: set[str] = set()
        self._output_names: list[str] = []
        self._output_idx: int = 0

    @staticmethod
    def _validate_onnx_file(path: Path) -> int:
        import onnxruntime as ort

        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = 1
        sess_opts.inter_op_num_threads = 1
        sess = ort.InferenceSession(str(path), sess_options=sess_opts, providers=["CPUExecutionProvider"])
        _, _, dim = validate_embedding_outputs(list(sess.get_outputs()))
        return dim

    @property
    def onnx_path(self) -> Path:
        quant = self.model_dir / "model_quantized.onnx"
        if quant.is_file():
            return quant
        return self.model_dir / "model.onnx"

    @property
    def tokenizer_path(self) -> Path:
        return self.model_dir / "tokenizer.json"

    def is_downloaded(self) -> bool:
        return self.onnx_path.is_file() and self.tokenizer_path.is_file()

    def is_configured(self) -> bool:
        return is_local_onnx_runtime_available() and self.is_downloaded()

    def status(self) -> dict[str, Any]:
        rt_ok = is_local_onnx_runtime_available()
        dl_ok = self.is_downloaded()
        size_bytes = self.onnx_path.stat().st_size if self.onnx_path.is_file() else 0
        return {
            "provider": self.provider_id,
            "preset": self.preset,
            "repo": self.repo_id,
            "dim": self.default_dim,
            "runtime_available": rt_ok,
            "downloaded": dl_ok,
            "ready": rt_ok and dl_ok,
            "model_dir": str(self.model_dir),
            "onnx_mb": round(size_bytes / (1024 * 1024), 2) if size_bytes else 0.0,
        }

    def telemetry_snapshot(self) -> dict[str, Any]:
        snap = super().telemetry_snapshot()
        snap["is_local"] = True
        snap["preset"] = self.preset
        snap["dim"] = self.default_dim
        snap["runtime_available"] = is_local_onnx_runtime_available()
        snap["downloaded"] = self.is_downloaded()
        return snap

    def _ensure_loaded(self) -> tuple[Any, Any]:
        with self._load_lock:
            if self._session is not None and self._tokenizer is not None:
                return self._session, self._tokenizer
            if not self.is_configured():
                raise RuntimeError("Local ONNX embedding model is not installed or runtime unavailable")

            import onnxruntime as ort
            from tokenizers import Tokenizer

            tok = Tokenizer.from_file(str(self.tokenizer_path))
            tok.enable_truncation(max_length=self.max_length)
            tok.enable_padding(pad_id=0, pad_token="[PAD]")

            sess_opts = ort.SessionOptions()
            sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            sess_opts.intra_op_num_threads = max(1, min(4, os.cpu_count() or 2))
            sess_opts.inter_op_num_threads = 1

            model_path = self.onnx_path
            sess = ort.InferenceSession(
                str(model_path),
                sess_options=sess_opts,
                providers=["CPUExecutionProvider"],
            )
            try:
                out_idx, _out_name, detected_dim = validate_embedding_outputs(list(sess.get_outputs()))
            except ValueError:
                # Auto-purge invalid cached classifier ONNX (e.g. legacy dim=2 logits model) so re-download heals cleanly.
                del sess
                model_path.unlink(missing_ok=True)
                self._session = None
                raise

            self._input_names = {inp.name for inp in sess.get_inputs()}
            self._output_names = [out.name for out in sess.get_outputs()]
            self._output_idx = out_idx
            if detected_dim >= MIN_VALID_EMBED_DIM:
                self.default_dim = detected_dim
            self._tokenizer = tok
            self._session = sess
            return sess, tok

    def _encode_sync(self, texts: list[str], *, task_type: str = "CLASSIFICATION") -> tuple[list[list[float]], int]:
        import numpy as np

        sess, tok = self._ensure_loaded()
        prefix = self._prefix_query if task_type.upper() == "RETRIEVAL_QUERY" else self._prefix_passage
        prepared = [f"{prefix}{t[:1000]}" if prefix else t[:1000] for t in texts]
        encodings = tok.encode_batch(prepared)

        input_ids = np.array([e.ids for e in encodings], dtype=np.int64)
        attention_mask = np.array([e.attention_mask for e in encodings], dtype=np.int64)
        feeds: dict[str, Any] = {}
        if "input_ids" in self._input_names:
            feeds["input_ids"] = input_ids
        if "attention_mask" in self._input_names:
            feeds["attention_mask"] = attention_mask
        if "token_type_ids" in self._input_names:
            feeds["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)

        outputs = sess.run(None, feeds)
        raw = outputs[self._output_idx]
        if raw.ndim == 3:
            # Mean pooling masked by attention_mask
            mask = attention_mask[:, :, None].astype(np.float32)
            summed = (raw.astype(np.float32) * mask).sum(axis=1)
            denom = np.clip(mask.sum(axis=1), 1e-9, None)
            pooled = summed / denom
        elif raw.ndim == 2:
            pooled = raw.astype(np.float32)
        else:
            pooled = raw.reshape(len(texts), -1).astype(np.float32)

        out_dim = int(pooled.shape[1])
        if out_dim < MIN_VALID_EMBED_DIM:
            raise ValueError(f"ONNX embedding output dimension too small: {out_dim} (< {MIN_VALID_EMBED_DIM})")
        norms = np.linalg.norm(pooled, axis=1, keepdims=True)
        norms = np.clip(norms, 1e-12, None)
        normed = pooled / norms
        self.default_dim = out_dim
        return normed.tolist(), out_dim

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str = "",
        dim: int = 0,
        task_type: str = "CLASSIFICATION",
    ) -> EmbeddingResponse | None:
        _ = model, dim
        if not texts or not self.is_configured():
            return None
        t0 = time.perf_counter()
        try:
            vectors, out_dim = await asyncio.to_thread(self._encode_sync, texts, task_type=task_type)
        except Exception as exc:
            self.telemetry.record_error(f"{type(exc).__name__}: {exc}")
            return None
        latency = (time.perf_counter() - t0) * 1000.0
        self.telemetry.record_call(latency_ms=latency, prompt_tokens=0)
        return EmbeddingResponse(
            vectors=vectors,
            dim=out_dim,
            model=self.preset,
            provider=self.provider_id,
            input_tokens=0,
            latency_ms=latency,
        )

    async def download_model(self, *, timeout_sec: float = 180.0) -> dict[str, Any]:
        """Downloads tokenizer.json and validated ONNX weights into data_dir/models/<preset>/ atomically."""
        if not is_local_onnx_runtime_available():
            return {
                "ok": False,
                "error": "Установите onnxruntime, tokenizers и numpy для локального эмбеддера",
                **self.status(),
            }
        self.model_dir.mkdir(parents=True, exist_ok=True)
        # Validate any pre-existing ONNX file; auto-purge broken/classifier cache before deciding whether to download.
        if self.onnx_path.is_file():
            try:
                await asyncio.to_thread(self._validate_onnx_file, self.onnx_path)
            except Exception:
                with self._load_lock:
                    self._session = None
                self.onnx_path.unlink(missing_ok=True)

        async with httpx.AsyncClient(follow_redirects=True, timeout=httpx.Timeout(timeout_sec, connect=15.0)) as client:
            # 1. Tokenizer
            if not self.tokenizer_path.is_file():
                r_tok = await client.get(self._tokenizer_url)
                if r_tok.status_code != 200 or not r_tok.content:
                    return {"ok": False, "error": f"Не удалось скачать tokenizer.json (HTTP {r_tok.status_code})", **self.status()}
                tmp_tok = self.tokenizer_path.with_suffix(".json.tmp")
                tmp_tok.write_bytes(r_tok.content)
                tmp_tok.replace(self.tokenizer_path)

            # 2. ONNX model (try quantized int8 first, then fp32; validate embedding output dim >= 64 before committing)
            if not self.onnx_path.is_file():
                last_err = "Нет доступных ONNX-файлов"
                downloaded = False
                for url in self._onnx_candidates:
                    low_url = url.lower()
                    target_name = (
                        "model_quantized.onnx"
                        if any(tag in low_url for tag in ("quant", "qint8", "int8"))
                        else "model.onnx"
                    )
                    dest = self.model_dir / target_name
                    tmp = dest.with_suffix(".onnx.tmp")
                    try:
                        async with client.stream("GET", url) as resp:
                            if resp.status_code != 200:
                                last_err = f"HTTP {resp.status_code} ({url})"
                                continue
                            with tmp.open("wb") as fh:
                                async for chunk in resp.aiter_bytes(chunk_size=131072):
                                    if chunk:
                                        fh.write(chunk)
                        if tmp.stat().st_size > 1024 * 100:
                            await asyncio.to_thread(self._validate_onnx_file, tmp)
                            tmp.replace(dest)
                            downloaded = True
                            break
                        tmp.unlink(missing_ok=True)
                    except Exception as exc:
                        tmp.unlink(missing_ok=True)
                        last_err = f"{type(exc).__name__}: {exc}"
                if not downloaded:
                    return {"ok": False, "error": f"Не удалось скачать ONNX-модель: {last_err}", **self.status()}

        # Validate session loads cleanly
        try:
            await asyncio.to_thread(self._ensure_loaded)
        except Exception as exc:
            return {"ok": False, "error": f"Ошибка загрузки ONNX-сессии: {exc}", **self.status()}
        return {"ok": True, **self.status()}
