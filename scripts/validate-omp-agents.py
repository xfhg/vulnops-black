#!/usr/bin/env python3
"""Validate the canonical OMP agent graph and its orchestration contracts."""

from __future__ import annotations

import sys
from pathlib import Path

from omp_agent_fields import frontmatter
from offline_package import ContractError, verify_native_skill_references


EXPECTED = {
    "vulnops-recon",
    "vulnops-recon-overview",
    "vulnops-recon-trust",
    "vulnops-recon-inputs",
    "vulnops-threat-hunter",
    "vulnops-threatmodel",
    "vulnops-deepdive-chunk",
    "vulnops-verify-one",
    "vulnops-reproduce-one",
    "vulnops-campaign-planning",
    "vulnops-intrusion",
    "vulnops-intrusion-campaign",
    "vulnops-gap-exploration",
    "vulnops-gap-investigator",
    "vulnops-synthesis",
    "vulnops-final-verification",
    "vulnops-independent-verify-one",
    "vulnops-remediation",
    "vulnops-remediate-one",
    "vulnops-advantage-planning",
    "vulnops-advantage-investigation",
    "vulnops-advantage-investigator",
    "vulnops-advantage-gap-exploration",
    "vulnops-advantage-gap-investigator",
    "vulnops-advantage-synthesis",
    "vulnops-advantage-final-verification",
    "vulnops-advantage-verify-one",
}
SPAWNS = {
    "vulnops-recon": {
        "vulnops-recon-overview",
        "vulnops-recon-trust",
        "vulnops-recon-inputs",
    },
    "vulnops-threat-hunter": {
        "vulnops-threatmodel",
        "vulnops-deepdive-chunk",
        "vulnops-verify-one",
        "vulnops-reproduce-one",
    },
    "vulnops-intrusion": {"vulnops-intrusion-campaign"},
    "vulnops-gap-exploration": {"vulnops-gap-investigator"},
    "vulnops-advantage-gap-exploration": {"vulnops-advantage-gap-investigator"},
    "vulnops-final-verification": {"vulnops-independent-verify-one"},
    "vulnops-remediation": {"vulnops-remediate-one"},
    "vulnops-advantage-investigation": {"vulnops-advantage-investigator", "vulnops-reproduce-one"},
    "vulnops-advantage-final-verification": {"vulnops-advantage-verify-one"},
}
ALLOWED_TOOLS = {"read", "write", "grep", "glob", "bash", "task", "wait", "yield"}
ROLE_CONTRACT = {
    "vulnops-recon": ("pi/task", "high"),
    "vulnops-threat-hunter": ("pi/task", "high"),
    "vulnops-campaign-planning": ("pi/slow", "high"),
    "vulnops-intrusion": ("pi/task", "high"),
    "vulnops-gap-exploration": ("pi/task", "high"),
    "vulnops-gap-investigator": ("pi/task", "high"),
    "vulnops-synthesis": ("pi/slow", "high"),
    "vulnops-final-verification": ("pi/task", "high"),
    "vulnops-independent-verify-one": ("pi/slow", "high"),
    "vulnops-remediation": ("pi/task", "high"),
    "vulnops-remediate-one": ("pi/slow", "high"),
    "vulnops-advantage-planning": ("pi/slow", "high"),
    "vulnops-advantage-investigation": ("pi/task", "high"),
    "vulnops-advantage-investigator": ("pi/slow", "high"),
    "vulnops-advantage-gap-exploration": ("pi/task", "high"),
    "vulnops-advantage-gap-investigator": ("pi/task", "high"),
    "vulnops-advantage-synthesis": ("pi/slow", "high"),
    "vulnops-advantage-final-verification": ("pi/task", "high"),
    "vulnops-advantage-verify-one": ("pi/slow", "high"),
}


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    directory = root / ".omp" / "agents"
    errors: list[str] = []
    try:
        verify_native_skill_references(root)
    except ContractError as exc:
        errors.append(str(exc))
    agents: dict[str, dict] = {}
    for path in sorted(directory.glob("vulnops-*.md")):
        try:
            metadata = frontmatter(path)
        except (OSError, ValueError) as exc:
            errors.append(f"{path.name}: {exc}")
            continue
        name = metadata.get("name")
        if not isinstance(name, str) or name != path.stem:
            errors.append(f"{path.name}: name must match filename")
            continue
        if name in agents:
            errors.append(f"{path.name}: duplicate agent name")
        agents[name] = metadata

    missing = EXPECTED - set(agents)
    extra = set(agents) - EXPECTED
    if missing:
        errors.append(f"missing canonical agents: {', '.join(sorted(missing))}")
    if extra:
        errors.append(f"unexpected VulnOps agents: {', '.join(sorted(extra))}")

    for name, metadata in agents.items():
        tools = metadata.get("tools")
        models = metadata.get("model")
        output = metadata.get("output")
        actual_spawns = set(metadata.get("spawns", []))
        expected_spawns = SPAWNS.get(name, set())
        if not isinstance(metadata.get("description"), str) or not metadata["description"].strip():
            errors.append(f"{name}: description is required")
        allowed_tools = ALLOWED_TOOLS | ({"ast_grep"} if name == "vulnops-deepdive-chunk" else set())
        if not isinstance(tools, list) or not tools or not set(tools) <= allowed_tools:
            errors.append(f"{name}: tools are missing or unsupported")
            tools = []
        if len(tools) != len(set(tools)):
            errors.append(f"{name}: tools must be unique")
        if metadata.get("blocking") is not False:
            errors.append(f"{name}: blocking must be false for supervised asynchronous execution")
        if not isinstance(models, list) or len(models) != 1 or not str(models[0]).startswith("pi/"):
            errors.append(f"{name}: exactly one generated pi role is required")
        if metadata.get("thinkingLevel") != "high":
            errors.append(f"{name}: canonical reasoning must be high")
        if not isinstance(output, dict) or not isinstance(output.get("properties"), dict) or not output["properties"]:
            errors.append(f"{name}: structured output properties are required")
        if actual_spawns != expected_spawns:
            errors.append(f"{name}: spawns do not match the canonical graph")
        if actual_spawns and not {"task", "wait", "read", "write"} <= set(tools):
            errors.append(f"{name}: spawning coordinator lacks task/wait or native lifecycle tools")
        if not actual_spawns and "task" in tools:
            errors.append(f"{name}: leaf worker must not spawn tasks")
        if name in ROLE_CONTRACT:
            expected_model, expected_thinking = ROLE_CONTRACT[name]
            actual_model = models[0] if isinstance(models, list) and models else None
            if (actual_model, metadata.get("thinkingLevel")) != (expected_model, expected_thinking):
                errors.append(f"{name}: role or reasoning tier does not match the canonical contract")
        for child in actual_spawns:
            if child not in agents:
                errors.append(f"{name}: unresolved spawned agent {child}")

    if errors:
        for error in errors:
            print(f"[validate-omp-agents] ERROR: {error}", file=sys.stderr)
        return 1
    print(f"[validate-omp-agents] OK: {len(agents)} canonical agents and {sum(map(len, SPAWNS.values()))} spawn edges")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
