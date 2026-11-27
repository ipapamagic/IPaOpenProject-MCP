#!/usr/bin/env python3
"""Idempotently wire the MCP locations into the existing OpenProject server block.

Usage: patch_nginx_site.py <site.conf> <include-path> <auth-path>

- If the include line is already present: no-op.
- Removes the reserved `<auth-path>` placeholder locations (the 503 block) and the
  comment lines directly above them, if present.
- Inserts `include <include-path>;` immediately before the first `location / {`.
Every other line is left untouched.
"""
import re
import sys


def block_end(text: str, open_brace: int) -> int:
    """Index just past the `}` matching text[open_brace] (quote/escape aware)."""
    depth, i, quote = 0, open_brace, None
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "#":
            nl = text.find("\n", i)
            i = len(text) if nl < 0 else nl
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise SystemExit("unbalanced braces; refusing to patch")


def remove_location(text: str, pattern: str) -> tuple[str, bool]:
    m = re.search(r"^[ \t]*location\s+" + pattern + r"\s*\{", text, re.M)
    if not m:
        return text, False
    start = m.start()
    end = block_end(text, m.end() - 1)
    # swallow trailing newline(s) of this block
    while end < len(text) and text[end] == "\n":
        end += 1
    # swallow contiguous comment lines directly above
    lines_before = text[:start].split("\n")
    # lines_before[-1] is '' (start is at a line start)
    k = len(lines_before) - 1
    while k > 0 and lines_before[k - 1].strip().startswith("#"):
        k -= 1
    start = len("\n".join(lines_before[:k])) + (1 if k > 0 else 0)
    return text[:start] + text[end:], True


def main() -> None:
    site, include_path, auth_path = sys.argv[1], sys.argv[2], sys.argv[3]
    src = open(site, encoding="utf-8").read()
    include_line = f"include {include_path};"
    if include_line in src:
        print("already patched")
        return
    a = re.escape(auth_path)
    out, r1 = remove_location(src, r"=\s*" + a)
    out, r2 = remove_location(out, r"\^~\s*" + a + "/")
    loc = re.search(r"^([ \t]*)location\s+/\s*\{", out, re.M)
    if not loc:
        raise SystemExit("no `location / {` found; refusing to patch")
    ind = loc.group(1)
    out = out[: loc.start()] + f"{ind}# OpenProject MCP (managed by IPaOpenProject-MCP deploy)\n{ind}{include_line}\n\n" + out[loc.start():]
    if re.search(r"location\s+(=|\^~)\s*" + a, out):
        raise SystemExit("placeholder still present after patch; refusing")
    open(site, "w", encoding="utf-8").write(out)
    print(f"patched (placeholder removed: {r1 or r2})")


if __name__ == "__main__":
    main()
