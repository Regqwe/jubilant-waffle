"""Unified AI model adapters (BaseModel -> LLM / Embedding / OCR / Decision -> ModelRouter)."""

from zeronoise.adapters.models.base import (
    BaseDecisionModel,
    BaseEmbeddingModel,
    BaseLLMModel,
    BaseModel,
    BaseOCRModel,
    ModelTelemetry,
    ProviderError,
    detect_image_mime,
)
from zeronoise.adapters.models.decision import LLMDecisionModel
from zeronoise.adapters.models.google import GeminiEmbeddingModel, GeminiLLMModel
from zeronoise.adapters.models.ocr import VisionOCRModel
from zeronoise.adapters.models.openai_compat import OpenAICompatEmbeddingModel, OpenAICompatLLMModel
from zeronoise.adapters.models.router import ModelRouter

__all__ = [
    "BaseModel",
    "BaseLLMModel",
    "BaseEmbeddingModel",
    "BaseOCRModel",
    "BaseDecisionModel",
    "ModelTelemetry",
    "ProviderError",
    "detect_image_mime",
    "GeminiLLMModel",
    "GeminiEmbeddingModel",
    "OpenAICompatLLMModel",
    "OpenAICompatEmbeddingModel",
    "VisionOCRModel",
    "LLMDecisionModel",
    "ModelRouter",
]
