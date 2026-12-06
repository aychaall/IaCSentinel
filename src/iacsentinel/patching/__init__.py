"""Patching and deterministic safety gate package."""

from .diff_utils import DiffFile, DiffHunk, apply_unified_diff, parse_unified_diff
from .gate import gate

__all__ = ["DiffFile", "DiffHunk", "parse_unified_diff", "apply_unified_diff", "gate"]
