#!/usr/bin/env python3
"""Runtime health and structured results for SYGNIF py tools.

Registered != exposed != installed != healthy.  This module probes the actual
execution context and returns deterministic states that prompts and the broker
can consume.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path

import engagement
import toolspec

# Conservative binary requirements.  Missing entries are reported as unknown,
# not guessed, and can be supplied by a tool's own `requires` metadata.
# Tools that can install their own dependency or use a shipped/bundled path.
AUTO_PROVISION = {
    "schemathesis": "auto-installs with pip when available",
    "cloud_audit": "auto-installs prowler in the toolbox",
    "graphw00f": "auto-installs in the toolbox",
    "clairvoyance": "auto-installs in the toolbox",
    "api_scan": "auto-installs schemathesis/graphw00f as needed",
    "browser": "uses installed Chromium/Chrome",
    "browser_flow": "uses ~/.sygnif/browser Playwright package (browser_setup)",
    "browser_setup": "installs Playwright and Chromium",
    "runtime_bootstrap": "installs local/container runtime tools",
    "iac_scan": "uses any of checkov/trivy/kics",
    "sca_scan": "uses any of osv-scanner/grype/trivy",
    "sbom": "uses syft or trivy",
    "k8s_audit": "uses kubescape/kube-bench/trivy/kube-hunter",
}

TOOL_BINARIES = {
    "browser": ["chromium", "chromium-browser", "google-chrome"],
    "browser_flow": ["node"], "browser_setup": ["node"],
    "http_session": [], "openapi_discover": [], "api_authz_matrix": [],
    "oauth_oidc_audit": [], "api_fuzz": [], "race_test": [],
    "http_smuggling_check": [], "graphql_audit": [], "ssrf_playbook": [],
    "ssrf_payloads": [], "ssrf_workflow": [], "ci_pipeline": [],
    "supply_chain_audit": [], "provenance_check": [], "runtime_bootstrap": [],
    "schemathesis": ["schemathesis"], "har": [],
    "sca_scan": ["osv-scanner", "grype", "trivy"],
    "sbom": ["syft", "trivy"],
    "iac_scan": ["checkov", "trivy", "kics"],
    "k8s_audit": ["kubescape", "kube-bench", "trivy", "kube-hunter"],
    "evidence": [], "cvss": [], "retest": [], "sarif_export": [],
    "tool_health": [], "tool_catalog": [], "coherence": [],
    "nmap": ["nmap"], "portscan": ["nmap"], "cidr_scan": ["nmap"],
    "masscan": ["masscan"], "nuclei": ["nuclei"], "dast": ["zap.sh", "zaproxy"],
    "recon": ["dig"], "subenum": [], "osint": ["dig"],
    "wpscan": ["wpscan"], "wp_vulnscan": ["curl"],
    "tls_check": ["testssl.sh", "sslscan"],
    "headers": [], "website": ["curl"], "webshot": ["chromium", "chromium-browser", "google-chrome"],
    "api_scan": ["curl"], "graphql": ["curl"], "graphw00f": ["graphw00f"],
    "clairvoyance": ["clairvoyance"], "jwt": ["jwt_tool"],
    "ssrf": ["curl"], "ssrf_catcher": [], "takeover": ["nuclei"],
    "secrets_scan": ["trufflehog"], "trufflehog": ["trufflehog"],
    "sast": ["semgrep"], "container_scan": ["trivy"],
    "cloud_audit": ["prowler"], "cloudx": ["pacu", "roadrecon", "azurehound"],
    "kube": ["kube-hunter", "kubectl"],
    "ad": ["netexec", "impacket-secretsdump", "certipy-ad"],
    "ad_enum": ["bloodhound-python"], "bloodyad": ["bloodyAD", "bloodyad"],
    "coerce": ["coercer", "ntlmrelayx"], "winrm": ["evil-winrm"],
    "bruteforce": ["hydra"], "crack": ["hashcat", "john"],
    "msf": ["msfconsole"], "metasploit": ["msfconsole"],
    "exploit_search": ["searchsploit"], "privesc": [], "postexploit": [],
    "wifi_capture": ["hcxdumptool"], "wifi_crack": ["hashcat", "aircrack-ng"],
    "netmon": ["zeek", "suricata"], "detect": ["yara", "clamscan"],
    "memforensics": ["volatility3", "vol.py", "vol"],
    "triage": ["velociraptor"], "velociraptor": ["velociraptor"],
    "falco": ["falco"], "wazuh": ["wazuh-control"],
    "sniff": ["tcpdump"], "arp": ["arpspoof", "bettercap"],
    "emulate": [], "c2": ["sliver-server", "sliver-client", "sliver"], "aitm": ["evilginx2", "evilginx"],
    "web": [], "brightdata": [], "github": [], "glab": ["glab"],
    "shodan": [], "intel": [], "bounty": [], "crypto": [],
    "shell": [], "read_file": [], "write_file": [], "note": [],
    "task": [], "reach": [], "finding": [], "report": [],
    "phase": [], "playbook": [], "inventory": [], "identity": [],
    "centre": [], "commander": [], "dev_apply_and_test": [],
    "purple": [], "kali": [], "kali_tools": [],
    "cell_info": ["mmcli"], "pw_strength": [],
}
# Tools that have a service dependency rather than just a binary.
SERVICE_DEPENDENCIES = {
    "centre": ["SYGNIF_PY_CENTRE_URL", "http://127.0.0.1:9100"],
    "commander": ["SYGNIF_PY_COMMANDER_URL", "http://127.0.0.1:9110"],
}


def _service_probe(url: str) -> bool:
    try:
        import urllib.request
        with urllib.request.urlopen(url.rstrip("/") + "/health", timeout=1.5) as resp:
            return 200 <= getattr(resp, "status", 200) < 500
    except Exception:
        return False


def _which_any(names) -> str:
    for name in names:
        if not name:
            continue
        p = shutil.which(name)
        if p:
            return p
    return ""


_TOOLBOX_CACHE = {}


def _toolbox_which(names, box: str) -> str:
    """Check the actual binary inside the resolved toolbox, with a short cache."""
    key = (box, tuple(names))
    now = time.time()
    hit = _TOOLBOX_CACHE.get(key)
    if hit and now - hit[0] < 60:
        return hit[1]
    found = ""
    if box:
        checks = "; ".join(
            "command -v " + _shquote(n) + " >/dev/null 2>&1 && echo FOUND:" + _shquote(n)
            for n in names if n)
        try:
            import subprocess
            p = subprocess.run(["docker", "exec", box, "bash", "-lc", checks],
                               capture_output=True, text=True, timeout=12)
            for line in (p.stdout or "").splitlines():
                if line.startswith("FOUND:"):
                    found = line.split(":", 1)[1].strip()
                    break
        except Exception:
            found = ""
    _TOOLBOX_CACHE[key] = (now, found)
    return found


def _shquote(value: str) -> str:
    return "'" + str(value).replace("'", "'\"'\"'") + "'"


def requirements_for(tool_name: str, spec: dict) -> list:
    req = spec.get("requires")
    # normalize_tool() gives every entry a `requires` key.  Built-in tools use
    # the map below even when their placeholder is empty; explicit non-empty
    # lists (including custom tools) always win.
    if isinstance(req, (list, tuple)) and req:
        return list(req)
    if tool_name in TOOL_BINARIES:
        return list(TOOL_BINARIES[tool_name])
    return list(req or [])


def _container_for_tool(tool_name: str) -> str:
    """Choose the execution container for a tool's health check."""
    if tool_name in {"netmon", "detect", "memforensics", "triage", "falco",
                     "wazuh", "purple", "emulate", "sniff", "arp", "wifi_capture",
                     "wifi_crack"}:
        try:
            import tools as _tools
            return _tools._def_container()
        except Exception:
            return ""
    try:
        import tools as _tools
        return _tools._toolbox_name(auto_create=False)
    except Exception:
        return ""


def check_tool(tool_name: str, spec: dict, context: str = "auto") -> dict:
    """Return a health record for one tool.

    state: healthy | missing_dependency | service_unconfigured | unknown |
           local_only | disabled | container_required | auto_provision
    """
    req = requirements_for(tool_name, spec)
    rec = {
        "tool": tool_name,
        "capability": toolspec.normalize_tool(tool_name, spec).get("capability"),
        "requires": req,
        "state": "unknown",
        "ready": False,
        "detail": "",
        "checked_at": int(time.time()),
    }
    if not req:
        rec.update(state="healthy", ready=True, detail="no external dependency declared")
    else:
        found = _which_any(req)
        if found:
            rec.update(state="healthy", ready=True, detail=found)
        else:
            rec.update(state="missing_dependency", ready=False,
                       detail="missing any of: " + ", ".join(req))
    if tool_name in SERVICE_DEPENDENCIES:
        env, default = SERVICE_DEPENDENCIES[tool_name]
        url = os.environ.get(env, default)
        if _service_probe(url):
            rec["state"] = "healthy"
            rec["detail"] = "service reachable at " + url
            rec["ready"] = True
        else:
            rec["state"] = "service_unconfigured"
            rec["detail"] = "requires " + env + " (tried " + url + "/health)"
            rec["ready"] = False
    # The toolbox can satisfy a missing host binary, but only if the actual
    # binary is present in the container.  A running container with a missing
    # tool is still a missing dependency.
    if not rec["ready"] and rec["state"] == "missing_dependency":
        box = _container_for_tool(tool_name)
        found = _toolbox_which(req, box) if box else ""
        if found:
            rec["state"] = "container_required"
            rec["detail"] += " (available in container " + box + ": " + found + ")"
            rec["ready"] = True
        elif box:
            rec["detail"] += " (container " + box + " is running but the binary is absent there too)"
        if not rec["ready"] and tool_name in AUTO_PROVISION:
            rec["state"] = "auto_provision"
            rec["detail"] = AUTO_PROVISION[tool_name]
            rec["ready"] = True
    # Tools that can operate as local-only are still useful when the binary is
    # absent?  Be honest: a wrapper with a hard dependency is not healthy.
    return rec


def check_registry(reg: dict, context: str = "auto") -> dict:
    checks = {name: check_tool(name, spec, context) for name, spec in reg.items()}
    ready = sum(1 for c in checks.values() if c.get("ready"))
    return {
        "total": len(checks),
        "ready": ready,
        "not_ready": len(checks) - ready,
        "checks": checks,
        "generated_at": int(time.time()),
    }


def capability_coverage(reg: dict, health: dict | None = None) -> dict:
    """Registered and healthy counts per capability.

    This makes the buffet auditable: a category can be registered but still
    have zero healthy tools, which is a coverage gap the model should not have
    to discover one failed call at a time.
    """
    health = health or check_registry(reg)
    out = {}
    for name, spec in reg.items():
        norm = toolspec.normalize_tool(name, spec)
        cap = norm.get("capability", "general")
        item = out.setdefault(cap, {"registered": 0, "ready": 0, "tools": [], "not_ready": []})
        item["registered"] += 1
        item["tools"].append(name)
        if (health.get("checks", {}).get(name) or {}).get("ready"):
            item["ready"] += 1
        else:
            item["not_ready"].append(name)
    return out


def healthy_registry(reg: dict, include_unknown: bool = True) -> dict:
    out = {}
    for name, spec in reg.items():
        h = check_tool(name, spec)
        if h["ready"] or (include_unknown and h["state"] == "unknown"):
            out[name] = spec
    return out


def classify_result(tool_name: str, result: str) -> dict:
    """Classify legacy string output into a structured result envelope."""
    s = str(result or "")
    low = s.lower()
    status = "ok"
    reason = ""
    if low.startswith("policy_denied"):
        status, reason = "policy_denied", "scope_boundary"
    elif low.startswith("[unknown tool"):
        status, reason = "unknown_tool", "not_registered"
    elif "missing tool(s):" in low:
        status, reason = "not_available", "missing_dependency"
    elif "not installed" in low and ("toolbox" in low or "host" in low):
        status, reason = "not_available", "missing_dependency"
    elif low.startswith("[operator declined"):
        status, reason = "declined", "operator"
    elif "[endpoint error:" in low or "[endpoint http" in low:
        status, reason = "transport_error", "model_endpoint"
    elif "[tool '" in low and " raised:" in low:
        status, reason = "execution_error", "exception"
    elif low.startswith("refused:"):
        status, reason = "policy_denied", "legacy_refusal"
    elif "exit=124" in low or "timeout after" in low:
        status, reason = "timeout", "execution_timeout"
    elif "exit=" in low:
        m = re.search(r"exit=(\d+)", low)
        if m and int(m.group(1)) != 0:
            status, reason = "nonzero_exit", "exit_" + m.group(1)
    return {
        "ok": status == "ok",
        "status": status,
        "reason": reason,
        "text": s,
        "tool": tool_name,
    }


def tool_health(args: dict) -> str:
    import tools
    names = str(args.get("tool", "") or "").strip()
    if names:
        reg = {n: tools.BUILTIN_TOOLS[n] for n in names.split(",") if n in tools.BUILTIN_TOOLS}
        if not reg:
            return "tool_health: unknown tool(s)"
    else:
        reg = tools.BUILTIN_TOOLS
    report = check_registry(reg)
    if str(args.get("summary", "true")).lower() in ("0", "false", "no"):
        return json.dumps(report, indent=2)
    lines = [f"tool health: {report['ready']}/{report['total']} ready"]
    for name, c in sorted(report["checks"].items()):
        if c["state"] != "healthy":
            lines.append(f"  {name:<20} {c['state']:<20} {c['detail']}")
    return "\n".join(lines)
