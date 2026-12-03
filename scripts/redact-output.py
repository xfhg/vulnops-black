#!/usr/bin/env python3
"""Emit a size-bounded, conservatively redacted text file."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "<redacted-private-key>"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "ghp_<redacted>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA<redacted>"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "sk-<redacted>"),
    (re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s]+"), r"\1<redacted>"),
    (re.compile(r"(?im)^((?:[<>]\s*)?(?:set-cookie|cookie):)[^\r\n]*"), r"\1 <redacted>"),
    (re.compile(r"(?i)((?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*)[^\s,;]+"), r"\1<redacted>"),
)


def redact(text: str) -> str:
    for pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def main() -> int:
    if sys.argv[1:] == ["--stream"]:
        # Bound the console preview, including a single unterminated binary/JSON response.
        # Drain the pipe after truncation so the probe still runs to its own exit status.
        remaining = 64 * 1024
        private_key = False
        while raw := sys.stdin.buffer.readline(remaining + 1):
            if len(raw) > remaining:
                print("[vulnops] console output truncated at 64 KiB", flush=True)
                while sys.stdin.buffer.read(64 * 1024):
                    pass
                break
            remaining -= len(raw)
            line = raw.decode("utf-8", errors="replace")
            if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", line):
                private_key = True
                print("<redacted-private-key>", flush=True)
            if private_key:
                private_key = not bool(re.search(r"-----END [A-Z ]*PRIVATE KEY-----", line))
            else:
                sys.stdout.write(redact(line))
                sys.stdout.flush()
        return 0
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    parser.add_argument("max_bytes", type=int)
    args = parser.parse_args()
    raw = args.path.read_bytes()
    truncated = len(raw) > args.max_bytes
    text = redact(raw[: args.max_bytes].decode("utf-8", errors="replace"))
    print(text, end="" if text.endswith("\n") else "\n")
    if truncated:
        print(f"[vulnops] output truncated at {args.max_bytes} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
