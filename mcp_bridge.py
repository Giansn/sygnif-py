#!/usr/bin/env python3
"""Model Context Protocol bridge for SYGNIF py.

Two directions:
  * server: expose the SYGNIF tool buffet to MCP clients (stdio, JSON-RPC 2.0)
  * client: connect external stdio MCP servers and expose their tools to the
    SYGNIF model as ordinary registry entries.

Stdlib only.  Protocol methods implemented: initialize, ping, tools/list,
tools/call, resources/list (empty), prompts/list (empty).  Notifications are
accepted without a response.  Tool calls go through the same engagement broker
and structured result envelope as native tools.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import threading
import time
from typing import Any

import engagement
import toolspec

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "sygnif-py", "version": "1.0"}


def _result(msg_id, result):
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _error(msg_id, code: int, message: str, data=None):
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


def _content(text: str, is_error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": str(text)}], "isError": bool(is_error)}


def _tool_result(envelope: dict) -> dict:
    return _content(envelope.get("text", ""), not envelope.get("ok", False))


class MCPStdioServer:
    def __init__(self, registry_getter, structured_runner):
        self.registry_getter = registry_getter
        self.structured_runner = structured_runner
        self._stop = False

    def handle(self, msg: dict):
        if not isinstance(msg, dict):
            return _error(None, -32600, "Invalid Request")
        method = msg.get("method")
        msg_id = msg.get("id")
        if msg_id is None:
            return None  # notification
        if method == "initialize":
            return _result(msg_id, {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False},
                                 "resources": {"listChanged": False},
                                 "prompts": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            })
        if method == "ping":
            return _result(msg_id, {})
        if method == "tools/list":
            reg = self.registry_getter()
            return _result(msg_id, {"tools": [
                toolspec.mcp_tool(n, reg[n]) for n in sorted(reg)
            ]})
        if method == "tools/call":
            params = msg.get("params") or {}
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                return _error(msg_id, -32602, "arguments must be an object")
            reg = self.registry_getter()
            if name not in reg:
                return _error(msg_id, -32602, "Unknown tool: " + name)
            env = self.structured_runner(reg, name, args)
            return _result(msg_id, _tool_result(env))
        if method == "resources/list":
            return _result(msg_id, {"resources": []})
        if method == "prompts/list":
            return _result(msg_id, {"prompts": []})
        return _error(msg_id, -32601, "Method not found: " + str(method))

    def serve_stdio(self):
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                out = _error(None, -32700, "Parse error")
                sys.stdout.write(json.dumps(out) + "\n")
                sys.stdout.flush()
                continue
            try:
                out = self.handle(msg)
            except Exception as e:
                out = _error(msg.get("id"), -32603, "Internal error: " + str(e))
            if out is not None:
                sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        return 0


class MCPStdioClient:
    """Minimal synchronous stdio MCP client with a background reader."""

    def __init__(self, command: str, args=None, env=None, cwd=None, timeout: int = 30):
        self.command = command
        self.args = list(args or [])
        self.env = env
        self.cwd = cwd
        self.timeout = timeout
        self.proc = None
        self._lock = threading.Lock()
        self._next_id = 1
        self._responses = {}
        self._reader = None

    def start(self):
        if self.proc:
            return
        argv = [self.command] + self.args
        env = dict(os.environ)
        if self.env:
            env.update({str(k): str(v) for k, v in self.env.items()})
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, bufsize=1,
                                     cwd=self.cwd, env=env)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "sygnif-py", "version": "1.0"},
        })
        self.notify("notifications/initialized", {})

    def _read_loop(self):
        try:
            for line in self.proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                mid = msg.get("id")
                if mid is not None:
                    self._responses[mid] = msg
        except Exception:
            pass

    def _send(self, obj: dict):
        if not self.proc or not self.proc.stdin:
            raise RuntimeError("MCP client not started")
        self.proc.stdin.write(json.dumps(obj, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def notify(self, method: str, params: dict):
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method: str, params: dict, timeout: int = None):
        self.start() if not self.proc else None
        with self._lock:
            mid = self._next_id
            self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": mid, "method": method, "params": params})
        deadline = time.time() + (timeout or self.timeout)
        while time.time() < deadline:
            if mid in self._responses:
                msg = self._responses.pop(mid)
                if "error" in msg:
                    raise RuntimeError(json.dumps(msg["error"]))
                return msg.get("result")
            if self.proc.poll() is not None:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError("MCP server exited " + str(self.proc.returncode) + ": " + err[-1000:])
            time.sleep(0.01)
        raise TimeoutError("MCP request timed out: " + method)

    def list_tools(self) -> list:
        result = self.request("tools/list", {})
        return result.get("tools", []) if isinstance(result, dict) else []

    def call_tool(self, name: str, arguments: dict) -> dict:
        result = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        if not isinstance(result, dict):
            return {"ok": False, "status": "protocol_error", "text": str(result)}
        text = ""
        for item in result.get("content", []):
            if isinstance(item, dict) and item.get("type") == "text":
                text += item.get("text", "")
        return {"ok": not result.get("isError", False),
                "status": "ok" if not result.get("isError", False) else "tool_error",
                "text": text,
                "raw": result}

    def close(self):
        try:
            if self.proc:
                self.proc.terminate()
                self.proc.wait(timeout=3)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        self.proc = None


def tool_name_for_server(server_name: str, tool_name: str) -> str:
    safe = "".join(c if c.isalnum() else "_" for c in (server_name + "_" + tool_name)).strip("_")
    return ("mcp_" + safe)[:64]


def load_mcp_config() -> dict:
    """Read external MCP servers from ~/.sygnif/sygnif-py-mcp.json.

    Shape: {"servers": {"name": {"command": "...", "args": [...], "env": {...},
              "cwd": "...", "enabled": true, "tools": ["optional allowlist"]}}}
    """
    path = Path(os.environ.get("SYGNIF_PY_MCP_CONFIG",
                               str(engagement_home() / ".sygnif" / "sygnif-py-mcp.json")))
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def engagement_home() -> Path:
    try:
        import engagement
        return engagement.HOME
    except Exception:
        return Path.home()


# Long-lived clients, keyed by their complete connection signature.  Reusing
# them prevents every build_registry() call from spawning another MCP server.
_MCP_CLIENTS = {}
_MCP_TOOLS = {}


def _server_key(sname: str, spec: dict) -> tuple:
    return (sname, str(spec.get("command", "")), tuple(spec.get("args") or []),
            tuple(sorted((spec.get("env") or {}).items())),
            str(spec.get("cwd") or ""), int(spec.get("timeout", 30) or 30))


def _get_client(sname: str, spec: dict, connect: bool = True):
    key = _server_key(sname, spec)
    if key in _MCP_CLIENTS:
        return _MCP_CLIENTS[key], _MCP_TOOLS.get(key, [])
    if not connect:
        return None, _MCP_TOOLS.get(key, [])
    client = MCPStdioClient(spec.get("command"), spec.get("args") or [],
                            spec.get("env") or {}, spec.get("cwd") or None,
                            int(spec.get("timeout", 30) or 30))
    client.start()
    tools_meta = client.list_tools()
    _MCP_CLIENTS[key] = client
    _MCP_TOOLS[key] = tools_meta
    return client, tools_meta


def close_external_clients():
    for client in list(_MCP_CLIENTS.values()):
        try:
            client.close()
        except Exception:
            pass
    _MCP_CLIENTS.clear()
    _MCP_TOOLS.clear()


def load_external_tools(reg: dict, config: dict | None = None, connect: bool = True) -> dict:
    """Merge tools from configured external MCP servers into reg.

    In connect=False mode only cached/schema metadata is used if present.
    """
    cfg = config if config is not None else load_mcp_config()
    servers = cfg.get("servers") or {}
    for sname, spec in servers.items():
        if not isinstance(spec, dict) or not spec.get("enabled", True):
            continue
        command = str(spec.get("command") or "").strip()
        if not command:
            continue
        allow = set(spec.get("tools") or [])
        tools_meta = spec.get("tool_cache") or []
        client = None
        if connect:
            try:
                client, tools_meta = _get_client(sname, spec, connect=True)
                spec["tool_cache"] = tools_meta
            except Exception:
                # Keep cached tools visible but mark them unavailable rather
                # than silently dropping the integration.
                if not tools_meta:
                    continue
        for tool in tools_meta:
            if not isinstance(tool, dict):
                continue
            tname = str(tool.get("name") or "")
            if not tname or (allow and tname not in allow):
                continue
            reg_name = tool_name_for_server(sname, tname)
            desc = str(tool.get("description") or ("External MCP tool " + sname + "." + tname))
            schema = tool.get("inputSchema") or {"type": "object", "properties": {}}
            if connect and client:
                # Keep the client alive for the lifetime of the registry entry.
                # Closing it here would close stdin/stdout before the first call.
                fn = (lambda a, c=client, n=tname: c.call_tool(n, a).get("text", ""))
                ready = True
            else:
                fn = (lambda a, n=tname, s=sname: f"[MCP server '{s}' is not connected]")
                ready = False
            reg[reg_name] = {
                "desc": desc, "description": desc, "args": {},
                "schema": schema, "func": fn,
                "capability": "mcp_external", "category": "mcp",
                "mcp_server": sname, "mcp_tool": tname, "mcp_ready": ready,
            }
    return reg


def external_client_for_config(config: dict | None = None) -> MCPStdioClient | None:
    """Convenience helper for long-lived MCP server clients."""
    cfg = config if config is not None else load_mcp_config()
    for name, spec in (cfg.get("servers") or {}).items():
        if isinstance(spec, dict) and spec.get("enabled", True) and spec.get("command"):
            return MCPStdioClient(spec["command"], spec.get("args") or [],
                                  spec.get("env") or {}, spec.get("cwd") or None,
                                  int(spec.get("timeout", 30) or 30))
    return None


def server_main(argv=None) -> int:
    import engagement
    import tools
    # Do not recursively load external MCP servers into our own server.
    reg = {n: toolspec.normalize_tool(n, tools.BUILTIN_TOOLS[n])
           for n in tools.BUILTIN_TOOLS}
    reg = engagement.prepare_registry(reg)
    server = MCPStdioServer(lambda: reg, tools.run_tool_structured)
    return server.serve_stdio()
