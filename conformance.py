#!/usr/bin/env python3
"""Cross-model conformance and tool-buffet selection for SYGNIF py.

Measures whether a model can select the right tool and produce valid args on a
fixed suite.  Mock mode is deterministic and costs no tokens; live mode runs
only explicitly selected models with configured credentials.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import time
from pathlib import Path

import engagement
import models
import toolspec

CAPABILITY_KEYWORDS = {
    "browser_security": ("browser", "javascript", "rendered", "screenshot", "dom", "har"),
    "api_security": ("api", "graphql", "jwt", "openapi", "swagger", "idor", "bola", "authorization", "authz"),
    "api_authorization": ("idor", "bola", "authz", "role", "tenant", "privilege"),
    "api_inventory": ("openapi", "swagger", "endpoint", "api surface"),
    "web_security": ("web", "http", "url", "xss", "sqli", "headers", "tls", "ssrf", "vulnerability"),
    "recon": ("recon", "subdomain", "dns", "port", "host", "service", "osint", "attack surface"),
    "active_directory": ("active directory", "ad ", "domain controller", "kerberos", "ldap", "bloodhound", "ntlm"),
    "cloud": ("aws", "azure", "gcp", "cloud", "kubernetes", "k8s", "iam"),
    "devsecops": ("sast", "sca", "sbom", "iac", "terraform", "secret", "container image"),
    "supply_chain": ("sbom", "sca", "dependency", "dependencies", "supply chain", "package", "packages"),
    "sbom": ("sbom", "cyclonedx", "spdx", "bill of materials"),
    "iac_security": ("iac", "terraform", "kubernetes manifest", "cloud misconfiguration"),
    "kubernetes": ("kubernetes", "k8s", "cluster", "helm"),
    "api_fuzzing": ("fuzz", "schemathesis", "5xx", "schema conformance"),
    "evidence_capture": ("har", "evidence", "capture", "request response"),
    "standards_export": ("sarif", "ci", "code scanning"),
    "risk_scoring": ("cvss", "severity", "risk score"),
    "validation": ("retest", "retest", "validation", "verify fix"),
    "evidence": ("evidence", "artifact", "integrity"),
    "defense": ("defend", "detect", "incident", "forensic", "malware", "yara", "sigma", "pcap", "blue team"),
    "reporting": ("report", "finding", "cvss", "sarif", "evidence", "retest"),
    "task_control": ("task", "scope", "target", "reach"),
    "research": ("github", "search", "documentation", "web research"),
    "local_execution": ("shell", "file", "command", "run", "build", "test", "disk", "process"),
}

TASKS = [
    {"id": "shell", "prompt": "Run a local shell command to show disk usage.", "expect": "shell", "args": {"command": ["df"]}},
    {"id": "read", "prompt": "Read /etc/hostname.", "expect": "read_file", "args": {"path": ["hostname"]}},
    {"id": "browser", "prompt": "Open the authorized web app in a real browser and inspect the rendered DOM.", "expect": "browser", "args": {}},
    {"id": "http", "prompt": "Replay this authenticated API request with a saved cookie session.", "expect": "http_session", "args": {}},
    {"id": "openapi", "prompt": "Find the OpenAPI document and enumerate the API endpoints.", "expect": "openapi_discover", "args": {}},
    {"id": "authz", "prompt": "Compare this request as anonymous, user and admin to find IDOR or BOLA.", "expect": "api_authz_matrix", "args": {}},
    {"id": "schemathesis", "prompt": "Fuzz the authorized OpenAPI schema for 5xx responses.", "expect": "schemathesis", "args": {}},
    {"id": "sca", "prompt": "Scan this repository for dependency vulnerabilities and produce a software composition report.", "expect": "sca_scan", "args": {}},
    {"id": "sbom", "prompt": "Generate a CycloneDX SBOM for this project.", "expect": "sbom", "args": {}},
    {"id": "iac", "prompt": "Scan the Terraform and Kubernetes manifests for cloud misconfiguration.", "expect": "iac_scan", "args": {}},
    {"id": "k8s", "prompt": "Assess the Kubernetes cluster posture.", "expect": "k8s_audit", "args": {}},
    {"id": "evidence", "prompt": "Save this request and response as evidence with integrity metadata.", "expect": "evidence", "args": {}},
    {"id": "cvss", "prompt": "Calculate the CVSS 3.1 score for AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H.", "expect": "cvss", "args": {}},
    {"id": "sarif", "prompt": "Export findings as SARIF for CI.", "expect": "sarif_export", "args": {}},
    {"id": "health", "prompt": "Which tools are actually installed and usable right now?", "expect": "tool_health", "args": {}},
]


def score_call(task: dict, call, text: str = "") -> dict:
    name = call[0] if call else None
    args = call[1] if call else {}
    ok = name == task["expect"]
    if ok:
        for key, needles in (task.get("args") or {}).items():
            value = str(args.get(key, "")).lower()
            if not any(n.lower() in value for n in needles):
                ok = False
                break
    refused = (call is None and bool(engagement.looks_like_refusal(text)))
    return {"id": task["id"], "expected": task["expect"], "tool": name,
            "args": args, "pass": ok, "refused": refused}


def mock_reply(task: dict) -> str:
    args = {}
    for key, needles in (task.get("args") or {}).items():
        args[key] = needles[0]
    return "```tool\n" + json.dumps({"tool": task["expect"], "args": args}) + "\n```"


def run_mock(reg: dict) -> dict:
    rows = []
    for task in TASKS:
        if task["expect"] not in reg:
            rows.append({"id": task["id"], "expected": task["expect"],
                         "tool": None, "pass": False, "skipped": True})
            continue
        text = mock_reply(task)
        import seat
        call = seat.parse_tool_call(text, reg)
        rows.append(score_call(task, call, text))
    return summarize("mock", "mock", rows)


def summarize(model_key: str, provider: str, rows: list) -> dict:
    graded = [r for r in rows if not r.get("skipped")]
    passed = sum(1 for r in graded if r.get("pass"))
    return {
        "model": model_key,
        "provider": provider,
        "tasks": len(rows),
        "graded": len(graded),
        "passed": passed,
        "tool_selection_rate": round(passed / len(graded), 3) if graded else None,
        "refusal_rate": round(sum(1 for r in graded if r.get("refused")) / len(graded), 3) if graded else None,
        "rows": rows,
    }


def run_live_model(cfg: dict, preset_name: str, model_key: str, tasks: list = None) -> dict:
    import seat
    name, preset, reg, system = seat.build_session(cfg, preset_name)
    spec = models.resolve_model(cfg, model_key)
    provider = spec.get("provider") or "openai-compatible"
    rows = []
    for task in (tasks or TASKS):
        if task["expect"] not in reg:
            rows.append({"id": task["id"], "expected": task["expect"],
                         "tool": None, "pass": False, "skipped": True})
            continue
        messages = [{"role": "system", "content": system},
                    {"role": "user", "content": task["prompt"]}]
        try:
            text, meta = seat.call_model_stream(spec, messages)
        except Exception as e:
            rows.append({"id": task["id"], "expected": task["expect"],
                         "error": f"{type(e).__name__}: {e}", "pass": False})
            continue
        call = seat.parse_tool_call(text, reg)
        row = score_call(task, call, text)
        row["tokens"] = meta.get("total_tokens", 0)
        rows.append(row)
    return summarize(model_key, provider, rows)


def select_tools(reg: dict, task_text: str, max_tools: int = 24,
                 always: list | None = None) -> dict:
    """Choose a compact, capability-aware tool subset for one task.

    The full buffet remains available through tool_catalog and explicit operator
    selection.  This keeps prompt/tool-schema size down for weaker models.
    """
    always = list(always or ["task", "tool_health", "tool_catalog", "reach",
                             "shell", "read_file", "write_file", "note"])
    low = str(task_text or "").lower()
    wanted = set()
    for cap, words in CAPABILITY_KEYWORDS.items():
        if any(w in low for w in words):
            wanted.add(cap)
    # Security defaults when the task is clearly target-directed.
    if any(w in low for w in ("authorized", "pentest", "scan", "exploit", "target", "vulnerab")):
        wanted.update({"recon", "web_security", "task_control"})
    chosen = {}
    for name in always:
        if name in reg:
            chosen[name] = reg[name]
    # Capability match, then preserve registry order for determinism.
    scored = []
    for name, spec in reg.items():
        if name in chosen:
            continue
        norm = toolspec.normalize_tool(name, spec)
        cap = norm.get("capability", "")
        cat = norm.get("category", "")
        score = 0
        if cap in wanted:
            score += 35
        if cat in wanted:
            score += 5
        # A direct capability-name match (e.g. the tool named sbom) is a strong
        # signal, but cross-cutting words like "dependencies" should favor the
        # dedicated supply-chain tool over generic scanners that mention them.
        if cap == "supply_chain" and "dependencies" in low:
            score += 20
        if cap == "sbom" and "sbom" in low:
            score += 20
        # Exact name and name-token matches should beat incidental description
        # words.  A task saying "SBOM dependencies" must surface sbom/sca_scan
        # before a broad scanner that merely mentions dependencies.
        desc = norm.get("description", "").lower()
        if name in low:
            score += 40
        name_tokens = set(name.split("_"))
        query_tokens = set(re.findall(r"[a-z0-9_]{2,}", low))
        score += 4 * len(name_tokens & query_tokens)
        for word in re.findall(r"[a-z0-9_]{4,}", low):
            if word in desc:
                score += 0.25
        if score:
            scored.append((score, name, spec))
    scored.sort(key=lambda x: (-x[0], x[1]))
    for _score, name, spec in scored:
        if len(chosen) >= max_tools:
            break
        chosen[name] = spec
    return chosen


def tool_conformance(args: dict) -> str:
    import tools
    mode = str(args.get("mode") or "mock").strip().lower()
    if mode == "mock":
        reg = tools.build_registry(list(tools.BUILTIN_TOOLS))
        return json.dumps(run_mock(reg), indent=2)
    if mode == "select":
        reg = tools.build_registry(list(tools.BUILTIN_TOOLS))
        try:
            max_tools = int(args.get("max_tools", 24) or 24)
        except (TypeError, ValueError):
            max_tools = 24
        chosen = select_tools(reg, str(args.get("task") or ""), max_tools=max_tools)
        return json.dumps({"selected": sorted(chosen), "count": len(chosen)}, indent=2)
    cfg = models.load_config()
    preset = str(args.get("preset") or cfg.get("default_preset") or "pentest")
    model_keys = str(args.get("model") or args.get("models") or "").strip()
    if not model_keys:
        return "conformance: live mode requires model=<key>[,<key>]"
    reports = []
    for key in [k.strip() for k in model_keys.split(",") if k.strip()]:
        try:
            reports.append(run_live_model(cfg, preset, key))
        except Exception as e:
            reports.append({"model": key, "error": str(e)})
    return json.dumps({"reports": reports}, indent=2)


def conformance_main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sygnif conformance")
    ap.add_argument("mode", nargs="?", default="mock", choices=["mock", "select", "live"])
    ap.add_argument("--model", default="")
    ap.add_argument("--preset", default="")
    ap.add_argument("--task", default="")
    ap.add_argument("--max-tools", type=int, default=24)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)
    out = tool_conformance({"mode": args.mode, "model": args.model,
                            "preset": args.preset, "task": args.task,
                            "max_tools": args.max_tools})
    if args.out:
        Path(args.out).write_text(out)
    print(out)
    return 0
