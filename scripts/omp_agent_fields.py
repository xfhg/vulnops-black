"""Read the offline subset of canonical agent frontmatter."""
from __future__ import annotations

from pathlib import Path
import re


def scalar(value: str) -> object:
    value = value.strip()
    if value in {"true", "false"}:
        return value == "true"
    if value.startswith("[") and value.endswith("]"):
        return [item.strip().strip("'\"") for item in value[1:-1].split(",") if item.strip()]
    return value.strip("'\"")


def frontmatter(path: Path) -> dict:
    """Parse the small top-level subset used by OMP agent frontmatter.

    This deliberately has no package dependency: readiness runs on prepared
    offline hosts before any optional Python environment is installed.
    """
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        raise ValueError("missing opening frontmatter delimiter")
    try:
        raw, body = text[4:].split("\n---\n", 1)
    except ValueError as exc:
        raise ValueError("missing closing frontmatter delimiter") from exc
    value: dict[str, object] = {}
    lines = raw.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        match = re.fullmatch(r"([A-Za-z][A-Za-z0-9]*):(?:\s*(.*))?", line)
        if not match:
            index += 1
            continue
        key, remainder = match.group(1), (match.group(2) or "").strip()
        if key == "autoloadSkills" and key in value:
            raise ValueError("duplicate autoloadSkills declaration")
        if remainder:
            value[key] = scalar(remainder)
            index += 1
            continue
        child_lines: list[str] = []
        index += 1
        while index < len(lines) and (not lines[index].strip() or lines[index][0].isspace()):
            child_lines.append(lines[index])
            index += 1
        if key in {"tools", "model", "spawns", "autoloadSkills"}:
            if key == "autoloadSkills" and any(
                child.strip() and not re.fullmatch(r"\s+-\s+[^#]+", child) for child in child_lines
            ):
                raise ValueError("autoloadSkills must contain skill names")
            value[key] = [
                item.group(1).strip().strip("'\"")
                for child in child_lines
                if (item := re.fullmatch(r"\s+-\s+(.+)", child))
            ]
        elif key == "output":
            properties_index = next((i for i, child in enumerate(child_lines) if child.strip() == "properties:"), None)
            has_property = properties_index is not None and any(
                re.fullmatch(r"\s{4,}[A-Za-z_][A-Za-z0-9_]*:\s*.*", child)
                for child in child_lines[properties_index + 1 :]
            )
            value[key] = {"properties": {"validated": True}} if has_property else {}
        else:
            value[key] = ""
    if not value or not body.strip():
        raise ValueError("frontmatter or prompt body is empty")
    return value
