"""Local LLM provider adapter package."""

from .client import (
    DEFAULT_MODEL_ID,
    DEFAULT_OLLAMA_URL,
    LLMCallMetric,
    configure_llm,
    get_call_metrics,
    get_last_outbound_payload,
    llm_call,
    load_prompt,
    reset_call_metrics,
)

__all__ = [
    "DEFAULT_MODEL_ID",
    "DEFAULT_OLLAMA_URL",
    "LLMCallMetric",
    "configure_llm",
    "get_call_metrics",
    "reset_call_metrics",
    "get_last_outbound_payload",
    "load_prompt",
    "llm_call",
]
