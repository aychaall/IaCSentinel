"""Unified-diff parsing and in-memory / isolated application utilities."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from iacsentinel.contracts import PatchValidationError

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[str] = field(default_factory=list)


@dataclass
class DiffFile:
    old_path: str
    new_path: str
    hunks: list[DiffHunk] = field(default_factory=list)

    @property
    def added_lines(self) -> list[str]:
        return [ln[1:] for h in self.hunks for ln in h.lines if ln.startswith("+")]

    @property
    def removed_lines(self) -> list[str]:
        return [ln[1:] for h in self.hunks for ln in h.lines if ln.startswith("-")]


def _clean_diff_path(raw: str) -> str:
    path = raw.strip().split("\t", 1)[0]
    if path.startswith(("a/", "b/")):
        return path[2:]
    return path


def parse_unified_diff(diff_text: str) -> list[DiffFile]:
    """Parse a unified diff into DiffFile objects. Raises PatchValidationError on invalid syntax."""
    if not diff_text or not diff_text.strip():
        raise PatchValidationError("Unified diff is empty")

    lines = diff_text.splitlines()
    files: list[DiffFile] = []
    current_file: DiffFile | None = None
    current_hunk: DiffHunk | None = None

    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("--- "):
            if i + 1 >= len(lines) or not lines[i + 1].startswith("+++ "):
                raise PatchValidationError("Unified diff missing '+++' header after '---'")
            old_path = _clean_diff_path(line[4:])
            new_path = _clean_diff_path(lines[i + 1][4:])
            current_file = DiffFile(old_path=old_path, new_path=new_path)
            files.append(current_file)
            current_hunk = None
            i += 2
            continue

        if line.startswith("@@ "):
            if current_file is None:
                raise PatchValidationError("Hunk header encountered before file header")
            m = _HUNK_HEADER_RE.match(line)
            if not m:
                raise PatchValidationError(f"Malformed hunk header: {line}")
            old_start = int(m.group(1))
            old_count = int(m.group(2) or "1")
            new_start = int(m.group(3))
            new_count = int(m.group(4) or "1")
            current_hunk = DiffHunk(old_start, old_count, new_start, new_count)
            current_file.hunks.append(current_hunk)
            i += 1
            continue

        if current_hunk is not None:
            if line.startswith((" ", "+", "-")):
                current_hunk.lines.append(line)
            elif line == r"\ No newline at end of file":
                pass
            else:
                raise PatchValidationError(f"Unexpected diff line inside hunk: {line!r}")
        i += 1

    if not files or not any(f.hunks for f in files):
        raise PatchValidationError("Unified diff contains no valid file hunks")

    return files


def apply_unified_diff(original_text: str, diff_text: str) -> str:
    """Apply a single-file unified diff cleanly to original_text."""
    diff_files = parse_unified_diff(diff_text)
    if len(diff_files) != 1:
        raise PatchValidationError(f"Expected single-file diff, got {len(diff_files)} files")

    orig_lines = original_text.splitlines()
    trailing_newline = original_text.endswith("\n")
    result: list[str] = []
    cursor = 0

    for hunk in diff_files[0].hunks:
        # 1-indexed in unified diff; 0 when creating from empty file
        target_idx = max(0, hunk.old_start - 1)
        if target_idx < cursor or target_idx > len(orig_lines):
            raise PatchValidationError(
                f"Hunk start line {hunk.old_start} out of bounds for file with {len(orig_lines)} lines"
            )

        # Allow small line-number offset (+/-10 lines) if all context/removed lines match verbatim.
        expected_orig = [ln[1:] for ln in hunk.lines if ln[0] in (" ", "-")]
        if expected_orig:
            def _matches_at(pos: int) -> bool:
                return pos >= cursor and pos + len(expected_orig) <= len(orig_lines) and orig_lines[pos : pos + len(expected_orig)] == expected_orig

            if not _matches_at(target_idx):
                for delta in range(1, 11):
                    if _matches_at(target_idx + delta):
                        target_idx = target_idx + delta
                        break
                    if _matches_at(target_idx - delta):
                        target_idx = target_idx - delta
                        break

        result.extend(orig_lines[cursor:target_idx])
        cursor = target_idx

        for dline in hunk.lines:
            tag = dline[0]
            content = dline[1:]
            if tag == " ":
                if cursor >= len(orig_lines) or orig_lines[cursor] != content:
                    raise PatchValidationError(f"Diff context mismatch near line {cursor + 1}: expected {content!r}")
                result.append(orig_lines[cursor])
                cursor += 1
            elif tag == "-":
                if cursor >= len(orig_lines) or orig_lines[cursor] != content:
                    raise PatchValidationError(f"Diff removal mismatch near line {cursor + 1}: expected {content!r}")
                cursor += 1
            elif tag == "+":
                result.append(content)

    result.extend(orig_lines[cursor:])
    joined = "\n".join(result)
    if trailing_newline or (result and diff_text.endswith("\n")):
        joined += "\n"
    return joined
