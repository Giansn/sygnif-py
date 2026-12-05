#!/usr/bin/env python3
"""System-wide coherence check for SYGNIF py.

Validates that the registry, schemas, presets, models, task broker, services,
package manifest and documentation agree with each other.  This is the
operational companion to the unit tests: it checks the whole system, not just
individual functions.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import engagement
import models
import tools
import toolspec


def _check(name: str, ok: bool, detail: str = "", severity: str = "error") -> dict:
    return {"check": name, "ok": bool(ok), "severity": severity, "detail": detail}


def run_checks(include_network: bool = False) -> dict:
    checks = []
    cfg = models.load_config()
    reg = tools.BUILTIN_TOOLS

    # Registry integrity
    names = set(reg)
    schema_errors = []
    for name, spec in reg.items():
        try:
            norm = toolspec.normalize_tool(name, spec)
            schema = norm["schema"]
            if schema.get("type") != "object":
                schema_errors.append(name + ":schema-type")
            if not callable(spec.get("func")):
                schema_errors.append(name + ":no-func")
            for req in schema.get("required", []):
                if req not in (schema.get("properties") or {}):
                    schema_errors.append(name + ":required-missing:" + req)
        except Exception as e:
            schema_errors.append(name + ":" + str(e))
    checks.append(_check("registry_schema", not schema_errors,
                         f"{len(reg)} tools; errors={schema_errors[:12]}"))

    # Presets must resolve and not contain duplicates.
    preset_errors = []
    for pname, preset in cfg.get("presets", {}).items():
        for tool in preset.get("tools", []):
            if tool not in reg:
                preset_errors.append(f"{pname}:missing:{tool}")
        dup = sorted({t for t in preset.get("tools", []) if preset["tools"].count(t) > 1})
        if dup:
            preset_errors.append(f"{pname}:duplicates:{dup}")
        if preset.get("model") not in cfg.get("models", {}):
            preset_errors.append(f"{pname}:bad-model:{preset.get('model')}")
    checks.append(_check("preset_integrity", not preset_errors,
                         f"{len(cfg.get('presets', {}))} presets; errors={preset_errors}"))

    # Model metadata/fallback references.
    model_errors = []
    for key in models.list_models(cfg):
        spec = cfg["models"][key]
        for fb in spec.get("fallbacks", []) or []:
            if fb not in cfg["models"]:
                model_errors.append(f"{key}:bad-fallback:{fb}")
        if spec.get("api_key_env") and not spec.get("base_url") and not spec.get("provider"):
            model_errors.append(f"{key}:key-without-endpoint")
    checks.append(_check("model_metadata", not model_errors,
                         f"{len(models.list_models(cfg))} models; errors={model_errors}"))

    # Capability coverage and health.
    health = __import__("toolhealth").check_registry(reg)
    checks.append(_check("tool_health", health["not_ready"] == 0,
                         f"{health['ready']}/{health['total']} ready; "
                         + ", ".join(f"{n}={c['state']}" for n, c in health["checks"].items()
                                    if not c["ready"]),
                         severity="warning"))
    cov = __import__("toolhealth").capability_coverage(reg, health)
    empty_caps = [cap for cap, v in cov.items() if v["ready"] == 0]
    checks.append(_check("capability_coverage", not empty_caps,
                         f"{len(cov)} capabilities; empty={empty_caps}",
                         severity="warning"))

    # Task broker invariants.
    task = engagement.active_task(require_active=False)
    if task:
        bad = [t for t in (task.get("targets") or [])
               if not engagement.target_decision(task, t).get("allowed")]
        checks.append(_check("active_task", not bad,
                             f"task={task.get('id')} targets={len(task.get('targets') or [])} bad={bad}"))
    else:
        checks.append(_check("active_task", True, "no active task", severity="info"))

    # Core tools available in the default preset.
    _, preset = models.get_preset(cfg, None)
    core = ["task", "reach", "tool_health", "tool_catalog", "shell", "read_file", "write_file"]
    missing_core = [t for t in core if t not in preset.get("tools", [])]
    checks.append(_check("default_preset_core", not missing_core,
                         f"preset={models.get_preset(cfg, None)[0]} missing={missing_core}"))

    # Services.
    import toolhealth
    for svc in ("centre", "commander"):
        h = toolhealth.check_tool(svc, reg[svc])
        checks.append(_check("service_" + svc, h["ready"], h["detail"], severity="warning"))

    # Package manifest and documentation consistency.  In an extracted
    # installer tree there is no build-dist.sh; the installer scripts are the
    # available package manifest, so check those instead.
    root = Path(__file__).resolve().parent
    manifest_files = [root / "build-dist.sh", root / "install.sh", root / "install.ps1"]
    present_manifests = [p for p in manifest_files if p.exists()]
    manifest_text = "\n".join(p.read_text(errors="replace") for p in present_manifests)
    for mod in ("engagement.py", "toolspec.py", "toolhealth.py", "advanced_tools.py",
                "browser_workflows.py", "deep_workflows.py", "conformance.py",
                "coherence.py", "mcp_bridge.py"):
        if present_manifests:
            ok = mod in manifest_text
            detail = "listed in build/install manifest"
        else:
            # An extracted runtime install has no manifest; verify the module
            # itself is present instead of failing a valid install.
            ok = (root / mod).is_file()
            detail = "present in installed runtime"
        checks.append(_check("package_" + mod, ok, detail))
    readme = (root / "README.md").read_text(errors="replace")
    checks.append(_check("readme_tool_count", f"{len(reg)} built-in tools" in readme,
                         f"README should state {len(reg)} built-in tools",
                         severity="warning"))
    tools_md_path = root / "TOOLS.md"
    if tools_md_path.exists():
        tools_md = tools_md_path.read_text(errors="replace")
        checks.append(_check("tools_md_current", f"{len(reg)} built-in tools" in tools_md,
                             f"TOOLS.md should state {len(reg)} built-in tools",
                             severity="warning"))

    # Model auth status (informational; missing keys are not a system failure).
    states = {k: models.model_status(cfg, k)[0] for k in models.list_models(cfg)}
    ready_models = [k for k, v in states.items() if v in ("ready", "keyless")]
    checks.append(_check("model_auth", bool(ready_models),
                         f"ready={ready_models}; needs-key={[k for k,v in states.items() if v=='needs-key']}; "
                         f"needs-login={[k for k,v in states.items() if v=='needs-login']}",
                         severity="warning"))

    failed = [c for c in checks if not c["ok"] and c["severity"] == "error"]
    warnings = [c for c in checks if not c["ok"] and c["severity"] == "warning"]
    return {
        "ok": not failed,
        "summary": {"checks": len(checks), "errors": len(failed), "warnings": len(warnings),
                    "tools": len(reg), "capabilities": len(cov),
                    "presets": len(cfg.get("presets", {})),
                    "models": len(models.list_models(cfg))},
        "errors": failed,
        "warnings": warnings,
        "checks": checks,
    }


def tool_coherence(args: dict) -> str:
    report = run_checks(include_network=str(args.get("network", "false")).lower() in ("1", "true", "yes"))
    if str(args.get("format", "summary")).lower() == "json":
        return json.dumps(report, indent=2)
    lines = [f"coherence: {'OK' if report['ok'] else 'ERRORS'} "
             f"({report['summary']['checks']} checks, {report['summary']['errors']} errors, "
             f"{report['summary']['warnings']} warnings)",
             f"tools={report['summary']['tools']} capabilities={report['summary']['capabilities']} "
             f"presets={report['summary']['presets']} models={report['summary']['models']}"]
    for c in report["errors"]:
        lines.append("  ERROR " + c["check"] + ": " + c["detail"])
    for c in report["warnings"]:
        lines.append("  WARN  " + c["check"] + ": " + c["detail"])
    for c in report["checks"]:
        if c["ok"]:
            lines.append("  ok    " + c["check"] + (": " + c["detail"] if c["detail"] else ""))
    return "\n".join(lines)


def coherence_main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="sygnif coherence")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--network", action="store_true")
    args = ap.parse_args(argv)
    report = run_checks(include_network=args.network)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(tool_coherence({"format": "summary"}))
    return 0 if report["ok"] else 1
