#!/usr/bin/env python3
"""Typed tool contracts for SYGNIF py.

The legacy registry stores {desc,args,func}.  ToolSpec keeps that shape usable
while adding JSON Schema, capability tags, health requirements and structured
result semantics.  Existing custom tools need no changes.
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any, Callable, Dict, List, Optional


def _arg_schema(name: str, hint: str) -> dict:
    """Build a useful JSON Schema from an existing argument hint."""
    h = (hint or "").strip()
    low = h.lower()
    schema: Dict[str, Any] = {"type": "string", "description": h}
    if name in {"ports", "timeout", "limit", "port", "start", "end", "max_tokens"}:
        schema["type"] = "integer"
    if low.startswith("dict") or " dict" in low:
        schema["type"] = "object"
    elif low.startswith("list") or "comma-separated" in low or "space-separated" in low:
        schema["type"] = "string"
    if "true|false" in low or "true/false" in low or low.startswith("optional 'true'") or low.startswith("optional true"):
        schema["type"] = "boolean"
    enum = []
    m = re.match(r"^([a-z0-9_.-]+(?:\|[a-z0-9_.-]+)+)$", low)
    if m and "|" in low and len(low) < 160:
        enum = low.split("|")
    if enum:
        schema["enum"] = enum
    if "default" in low:
        d = re.search(r"default[:=]?\s*([a-z0-9_.-]+)", low)
        if d:
            val = d.group(1)
            if schema["type"] == "integer":
                try: val = int(val)
                except ValueError: pass
            elif schema["type"] == "boolean":
                val = val.lower() in ("1", "true", "yes", "on")
            schema["default"] = val
    return schema


def infer_schema(tool_name: str, spec: dict) -> dict:
    """Infer a JSON Schema object from a legacy args mapping."""
    props = {}
    required = []
    for name, hint in (spec.get("args") or {}).items():
        props[name] = _arg_schema(name, str(hint))
        h = str(hint or "").lower()
        if "required" in h or "(required)" in h:
            required.append(name)
    # High-confidence required fields for core tools.
    if tool_name in {"shell", "read_file", "write_file"}:
        key = {"shell": "command", "read_file": "path", "write_file": "path"}[tool_name]
        if key not in required:
            required.append(key)
    if tool_name in {"task", "reach"} and tool_name == "reach":
        pass  # target is optional by design; task supplies a default.
    out = {
        "type": "object",
        "properties": props,
        "additionalProperties": False,
    }
    if required:
        out["required"] = required
    return out


def compact_schema(tool_name: str, spec: dict) -> dict:
    """Schema used for native tool calling; preserves explicit schemas."""
    schema = spec.get("schema")
    if isinstance(schema, dict):
        return copy.deepcopy(schema)
    return infer_schema(tool_name, spec)


def tool_description(spec: dict) -> str:
    return str(spec.get("desc") or spec.get("description") or "").strip()


def normalize_tool(tool_name: str, spec: dict) -> dict:
    """Return an isolated, normalized tool definition.

    Always deep-copies nested args/schema so session-level rewrites cannot leak
    into BUILTIN_TOOLS or another seat.
    """
    out = copy.deepcopy(dict(spec))
    out["name"] = tool_name
    out.setdefault("desc", out.get("description", ""))
    out["description"] = tool_description(out)
    out["schema"] = compact_schema(tool_name, out)
    out.setdefault("capability", infer_capability(tool_name, out))
    out.setdefault("category", infer_category(tool_name, out))
    out.setdefault("requires", [])
    out.setdefault("produces", ["text"])
    out.setdefault("risk", "normal")
    out.setdefault("timeout", 120)
    out.setdefault("target_arg", infer_target_arg(tool_name, out))
    return out


def infer_capability(tool_name: str, spec: dict) -> str:
    explicit = spec.get("capability")
    if explicit:
        return str(explicit)
    if tool_name in {"web", "brightdata", "github", "glab"}:
        return "research"
    if tool_name in {"shell", "read_file", "write_file", "dev_apply_and_test"}:
        return "local_execution"
    if tool_name in {"task", "reach", "inventory", "phase", "playbook"}:
        return "task_control"
    if tool_name in {"finding", "report", "note", "identity"}:
        return "reporting"
    if tool_name in {"centre", "commander"}:
        return "control_plane"
    if tool_name in {"detect", "triage", "netmon", "memforensics", "falco", "wazuh", "emulate"}:
        return "defense"
    if tool_name in {"container_scan", "sast", "secrets_scan", "trufflehog", "pw_strength"}:
        return "devsecops"
    if tool_name in {"ad", "ad_enum", "bloodyad", "coerce", "winrm"}:
        return "active_directory"
    if tool_name in {"cloud_audit", "cloudx", "kube"}:
        return "cloud"
    if tool_name in {"wifi_capture", "wifi_crack", "arp", "sniff"}:
        return "network_l2"
    if tool_name in {"graphql", "graphw00f", "clairvoyance", "jwt", "api_scan"}:
        return "api_security"
    if tool_name in {"dast", "nuclei", "wpscan", "wp_vulnscan", "headers", "tls_check", "ssrf", "ssrf_catcher", "webshot", "website"}:
        return "web_security"
    if tool_name in {"recon", "subenum", "osint", "portscan", "cidr_scan", "netenum", "takeover", "akamai", "shodan", "website"}:
        return "recon"
    if tool_name in {"msf", "metasploit", "exploit_search", "privesc", "postexploit", "bruteforce", "crack", "c2", "aitm", "velociraptor", "emulate"}:
        return "exploitation"
    return "general"


def infer_category(tool_name: str, spec: dict) -> str:
    explicit = spec.get("category")
    if explicit:
        return str(explicit)
    cap = infer_capability(tool_name, spec)
    return {
        "local_execution": "core",
        "research": "core",
        "task_control": "core",
        "reporting": "core",
        "control_plane": "core",
        "defense": "defense",
        "devsecops": "devsecops",
        "active_directory": "network",
        "cloud": "cloud",
        "network_l2": "network",
        "api_security": "web",
        "web_security": "web",
        "recon": "recon",
        "exploitation": "exploit",
    }.get(cap, "general")


def infer_target_arg(tool_name: str, spec: dict) -> str:
    for key in ("target", "url", "domain", "host", "rhost", "cidr", "dc"):
        if key in (spec.get("args") or {}):
            return key
    return ""


def mcp_tool(tool_name: str, spec: dict) -> dict:
    """MCP tool descriptor (JSON Schema inputSchema)."""
    norm = normalize_tool(tool_name, spec)
    return {
        "name": tool_name,
        "description": norm["description"],
        "inputSchema": norm["schema"],
    }


def openai_tool(tool_name: str, spec: dict) -> dict:
    """OpenAI-compatible native tool descriptor."""
    norm = normalize_tool(tool_name, spec)
    return {
        "type": "function",
        "function": {
            "name": tool_name,
            "description": norm["description"],
            "parameters": norm["schema"],
        },
    }


def anthropic_tool(tool_name: str, spec: dict) -> dict:
    """Anthropic-style tool descriptor for CLI/API adapters."""
    norm = normalize_tool(tool_name, spec)
    return {
        "name": tool_name,
        "description": norm["description"],
        "input_schema": norm["schema"],
    }


def public_catalog(reg: dict) -> list:
    out = []
    for name, spec in sorted(reg.items()):
        norm = normalize_tool(name, spec)
        out.append({
            "name": name,
            "description": norm["description"],
            "capability": norm["capability"],
            "category": norm["category"],
            "schema": norm["schema"],
            "requires": norm.get("requires", []),
            "produces": norm.get("produces", []),
            "risk": norm.get("risk", "normal"),
            "target_arg": norm.get("target_arg", ""),
        })
    return out


def to_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)
