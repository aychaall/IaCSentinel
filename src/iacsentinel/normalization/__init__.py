"""Finding normalization and deduplication package."""

from .normalizer import deduplicate_findings, normalize_checkov, normalize_trivy

__all__ = ["normalize_checkov", "normalize_trivy", "deduplicate_findings"]
