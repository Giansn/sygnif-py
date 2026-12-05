#!/usr/bin/env python3
"""Non-interactive runner over the sygnif-py tool registry.

The seat REPL (seat.py) needs a model/API key to drive tools through an LLM.
This bypasses that: it imports the tool registry directly and invokes one tool
with explicit args, so another agent (or a script) can reach the full built-in
tool buffet without a chat loop or a key.

    tool_cli.py list                     # name + one-line desc for every tool
    tool_cli.py info <tool>              # full desc + arg schema for one tool
    tool_cli.py run <tool> [k=v ...]     # invoke a tool, print its string result
    tool_cli.py run <tool> --json '{...}'  # pass args as a JSON object

Values are strings by default; JSON-looking values (ints, true/false, lists,
objects) are parsed. Use --json for anything awkward to express as k=v.
"""
from __future__ import annotations

import json
import sys

import tools


def _coerce(v: str):
    try:
        return json.loads(v)
    except (ValueError, TypeError):
        return v


def _parse_kv(pairs: list[str]) -> dict:
    args: dict = {}
    i = 0
    while i < len(pairs):
        tok = pairs[i]
        if tok == "--json":
            args.update(json.loads(pairs[i + 1]))
            i += 2
            continue
        if "=" not in tok:
            raise SystemExit(f"bad arg '{tok}': expected key=value or --json '{{...}}'")
        k, v = tok.split("=", 1)
        args[k] = _coerce(v)
        i += 1
    return args


def main(argv: list[str]) -> int:
    reg = tools.BUILTIN_TOOLS
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd = argv[0]

    if cmd == "list":
        for name in sorted(reg):
            desc = (reg[name].get("desc") or "").strip().split("\n")[0]
            print(f"{name:<20} {desc[:100]}")
        print(f"\n{len(reg)} tools")
        return 0

    if cmd == "info":
        if len(argv) < 2 or argv[1] not in reg:
            raise SystemExit(f"usage: info <tool>  (one of {len(reg)} tools; see 'list')")
        t = reg[argv[1]]
        print(f"# {argv[1]}\n\n{(t.get('desc') or '').strip()}\n\nargs:")
        for k, v in (t.get("args") or {}).items():
            print(f"  {k}: {v}")
        return 0

    if cmd == "run":
        if len(argv) < 2:
            raise SystemExit("usage: run <tool> [key=value ...] [--json '{...}']")
        name = argv[1]
        if name not in reg:
            raise SystemExit(f"[unknown tool '{name}'. see 'tool_cli.py list']")
        args = _parse_kv(argv[2:])
        out = tools.run_tool(reg, name, args)
        print(out)
        return 0

    raise SystemExit(f"unknown command '{cmd}'. see --help")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
