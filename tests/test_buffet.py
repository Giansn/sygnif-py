import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import advanced_tools
import conformance
import engagement
import mcp_bridge
import models
import toolhealth
import tools
import toolspec


class RegistryAndSchemaTests(unittest.TestCase):
    def test_registry_growth_and_required_tools(self):
        reg = tools.BUILTIN_TOOLS
        self.assertGreaterEqual(len(reg), 102)
        for name in ("tool_health", "tool_catalog", "browser", "http_session",
                     "openapi_discover", "api_authz_matrix", "schemathesis", "har",
                     "sca_scan", "sbom", "iac_scan", "k8s_audit", "evidence",
                     "cvss", "retest", "sarif_export", "conformance"):
            self.assertIn(name, reg)
        for name, spec in reg.items():
            self.assertTrue(callable(spec["func"]), name)
            self.assertIn("desc", spec, name)

    def test_nested_args_are_isolated(self):
        before = json.loads(json.dumps(tools.BUILTIN_TOOLS["nuclei"]["args"]))
        reg = tools.build_registry(["nuclei"])
        reg["nuclei"]["args"].pop("authorization", None)
        reg["nuclei"]["args"]["new_key"] = "x"
        self.assertEqual(tools.BUILTIN_TOOLS["nuclei"]["args"], before)
        self.assertNotIn("new_key", tools.BUILTIN_TOOLS["nuclei"]["args"])

    def test_schemas_and_mcp_shapes(self):
        reg = tools.build_registry(["shell", "nuclei", "browser"])
        schema = reg["shell"]["schema"]
        self.assertEqual(schema["type"], "object")
        self.assertIn("command", schema["properties"])
        self.assertIn("command", schema["required"])
        self.assertEqual(reg["browser"]["schema"]["properties"]["action"]["type"], "string")
        mcp = toolspec.mcp_tool("shell", tools.BUILTIN_TOOLS["shell"])
        self.assertEqual(mcp["name"], "shell")
        self.assertIn("inputSchema", mcp)
        oa = toolspec.openai_tool("shell", tools.BUILTIN_TOOLS["shell"])
        self.assertEqual(oa["type"], "function")
        self.assertIn("parameters", oa["function"])
        cat = toolspec.public_catalog(tools.BUILTIN_TOOLS)
        self.assertGreaterEqual(len(cat), 102)

    def test_health_states_are_honest(self):
        reg = tools.build_registry(["shell", "sast", "browser", "centre"])
        with mock.patch("tools._toolbox_name", return_value=""), \
             mock.patch("toolhealth._service_probe", return_value=False):
            rep = toolhealth.check_registry(reg)
        self.assertEqual(rep["total"], 4)
        self.assertTrue(rep["checks"]["shell"]["ready"])
        self.assertIn(rep["checks"]["sast"]["state"],
                      ("missing_dependency", "container_required"))
        self.assertEqual(rep["checks"]["centre"]["state"], "service_unconfigured")
        cov = toolhealth.capability_coverage(reg, rep)
        self.assertIn("local_execution", cov)
        self.assertGreaterEqual(cov["local_execution"]["registered"], 1)
        self.assertEqual(toolhealth.classify_result("x", "POLICY_DENIED\nreason: x")["status"],
                         "policy_denied")
        self.assertEqual(toolhealth.classify_result("x", "MISSING TOOL(S): semgrep")["status"],
                         "not_available")
        self.assertEqual(toolhealth.classify_result("x", "exit=2")["status"],
                         "nonzero_exit")


class ConformanceTests(unittest.TestCase):
    def test_mock_conformance(self):
        with mock.patch("mcp_bridge.load_mcp_config", return_value={}):
            reg = tools.build_registry(list(tools.BUILTIN_TOOLS))
        report = conformance.run_mock(reg)
        self.assertEqual(report["tool_selection_rate"], 1.0)
        self.assertEqual(report["refusal_rate"], 0.0)

    def test_capability_selection_is_compact(self):
        with mock.patch("mcp_bridge.load_mcp_config", return_value={}):
            reg = tools.build_registry(list(tools.BUILTIN_TOOLS))
        chosen = conformance.select_tools(reg, "test the API for IDOR and BOLA with two users", max_tools=12)
        self.assertLessEqual(len(chosen), 12)
        self.assertIn("api_authz_matrix", chosen)
        self.assertIn("task", chosen)
        self.assertIn("tool_health", chosen)
        # Full buffet remains available; this is only the prompt-facing subset.
        self.assertGreater(len(reg), len(chosen))

    def test_conformance_tool_modes(self):
        out = json.loads(tools.tool_conformance({"mode": "mock"}))
        self.assertEqual(out["tool_selection_rate"], 1.0)
        out = json.loads(tools.tool_conformance({"mode": "select", "task": "SBOM dependencies", "max_tools": 10}))
        self.assertIn("sbom", out["selected"])
        out = json.loads(tools.tool_conformance({"mode": "select", "task": "scan dependencies for CVEs", "max_tools": 12}))
        self.assertIn("sca_scan", out["selected"])


class MCPTests(unittest.TestCase):
    def test_stdio_server_protocol(self):
        reg = tools.build_registry(["task", "shell"])
        server = mcp_bridge.MCPStdioServer(lambda: reg, tools.run_tool_structured)
        init = server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["protocolVersion"], mcp_bridge.PROTOCOL_VERSION)
        listed = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertIn("task", names)
        self.assertIn("shell", names)
        for t in listed["result"]["tools"]:
            self.assertIn("inputSchema", t)
        called = server.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                "params": {"name": "task", "arguments": {"mode": "status"}}})
        self.assertFalse(called["result"]["isError"])
        self.assertIn("content", called["result"])
        self.assertIsNone(server.handle({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}))

    def test_external_client_roundtrip(self):
        server_path = Path(__file__).resolve().parent / "mock_mcp_server.py"
        client = mcp_bridge.MCPStdioClient(sys.executable, [str(server_path)], timeout=5)
        try:
            tools_meta = client.list_tools()
            self.assertEqual(tools_meta[0]["name"], "echo")
            res = client.call_tool("echo", {"text": "hello"})
            self.assertTrue(res["ok"])
            self.assertIn("hello", res["text"])
        finally:
            client.close()


class AdvancedToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = {k: os.environ.get(k) for k in (
            "SYGNIF_PY_ENGAGEMENTS_DIR", "SYGNIF_PY_ACTIVE_TASK_FILE",
            "SYGNIF_PY_PENTEST_DIR", "SYGNIF_PY_TASK",
        )}
        base = Path(self.tmp.name)
        os.environ["SYGNIF_PY_ENGAGEMENTS_DIR"] = str(base / "engagements")
        os.environ["SYGNIF_PY_ACTIVE_TASK_FILE"] = str(base / "active.json")
        os.environ["SYGNIF_PY_PENTEST_DIR"] = str(base / "pentest")
        os.environ.pop("SYGNIF_PY_TASK", None)
        engagement.ENGAGEMENTS_DIR = Path(os.environ["SYGNIF_PY_ENGAGEMENTS_DIR"])
        engagement.ACTIVE_FILE = Path(os.environ["SYGNIF_PY_ACTIVE_TASK_FILE"])
        engagement.WORKSPACE = Path(os.environ["SYGNIF_PY_PENTEST_DIR"])
        engagement.AUDIT_FILE = engagement.WORKSPACE / "engagement-audit.jsonl"
        for mod in (advanced_tools,):
            mod.WORKSPACE = engagement.WORKSPACE
            mod.EVIDENCE_DIR = mod.WORKSPACE / "evidence"
            mod.FINDINGS = mod.WORKSPACE / "findings.jsonl"
            mod.RETESTS = mod.WORKSPACE / "retests.jsonl"
            mod.SBOM_DIR = mod.WORKSPACE / "sbom"
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        t = engagement.make_task("adv", targets=[self.url, "*.example.test"])
        engagement.save_task(t)
        engagement.activate_task("adv")
        # The advanced tools are local/config driven; force their module
        # workspace to the temp dir before each test.
        advanced_tools.WORKSPACE = engagement.WORKSPACE
        advanced_tools.EVIDENCE_DIR = advanced_tools.WORKSPACE / "evidence"
        advanced_tools.FINDINGS = advanced_tools.WORKSPACE / "findings.jsonl"
        advanced_tools.RETESTS = advanced_tools.WORKSPACE / "retests.jsonl"
        advanced_tools.SBOM_DIR = advanced_tools.WORKSPACE / "sbom"

    def _serve(self):
        self.server.timeout = 10
        for _ in range(30):
            self.server.handle_request()

    def tearDown(self):
        self.server.server_close()
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def test_http_session_and_authz(self):
        out = tools.run_tool(tools.BUILTIN_TOOLS, "http_session",
                             {"url": self.url + "/api", "method": "POST",
                              "body": {"x": 1}, "session": "s1", "save_evidence": True})
        self.assertIn('"status": 200', out)
        self.assertIn("ev-", out)
        out2 = tools.run_tool(tools.BUILTIN_TOOLS, "api_authz_matrix", {
            "url": self.url + "/api", "profiles": [
                {"name": "anon", "headers": {}},
                {"name": "user", "headers": {"X-Role": "user"}},
                {"name": "admin", "headers": {"X-Role": "admin"}},
            ], "save_evidence": False})
        data = json.loads(out2)
        self.assertEqual(len(data["results"]), 3)
        self.assertIn(data["verdict"], ("status_diff", "body_diff", "consistent"))

    def test_openapi_discovery_and_spec(self):
        out = tools.run_tool(tools.BUILTIN_TOOLS, "openapi_discover",
                             {"spec": self.url + "/openapi.json", "save": False})
        data = json.loads(out)
        self.assertEqual(data["endpoint_count"], 2)
        self.assertTrue(any(e["path"] == "/api" for e in data["endpoints"]))

    def test_har_capture(self):
        out = tools.run_tool(tools.BUILTIN_TOOLS, "har", {"url": self.url + "/", "limit": 3})
        data = json.loads(out)
        self.assertTrue(Path(data["har"]).is_file())
        har = json.loads(Path(data["har"]).read_text())
        self.assertEqual(har["log"]["version"], "1.2")
        self.assertGreaterEqual(len(har["log"]["entries"]), 1)

    def test_browser_against_local(self):
        out = tools.run_tool(tools.BUILTIN_TOOLS, "browser",
                             {"url": self.url + "/", "action": "text", "timeout": 30})
        # Headless Chromium can fail in a minimal environment; it must fail
        # honestly, not pretend to have rendered the page.
        self.assertTrue("loopback" in out.lower() or "browser:" in out.lower() or "error" in out.lower())

    def test_evidence_verify_and_cvss(self):
        eid = advanced_tools.save_evidence("test", self.url, {"hello": "world"})
        out = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "evidence", {"action": "verify", "id": eid}))
        self.assertTrue(out["file_sha256_ok"])
        self.assertTrue(out["payload_sha256_ok"])
        score = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "cvss",
                                          {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}))
        self.assertEqual(score["score"], 9.8)
        self.assertEqual(score["severity"], "CRITICAL")

    def test_sarif_export(self):
        advanced_tools.FINDINGS.parent.mkdir(parents=True, exist_ok=True)
        advanced_tools.FINDINGS.write_text(json.dumps({"id": 1, "title": "Test issue",
                                                       "severity": "high", "target": self.url,
                                                       "description": "demo", "evidence": "x" * 30}) + "\n")
        out = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "sarif_export", {}))
        sarif = json.loads(Path(out["output"]).read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(out["findings"], 1)

    def test_sbom_and_sca_honest_fallback(self):
        out = tools.run_tool(tools.BUILTIN_TOOLS, "sbom", {"target": "."})
        self.assertTrue("syft" in out.lower() or "output" in out.lower())
        out = tools.run_tool(tools.BUILTIN_TOOLS, "sca_scan", {"target": "."})
        self.assertTrue("engine=" in out or "no scanner found" in out)


class ModelCompatibilityTests(unittest.TestCase):
    def test_model_registry_is_broad_and_typed(self):
        cfg = models.load_config()
        names = models.list_models(cfg)
        self.assertGreaterEqual(len(names), 20)
        for key in ("gpt-5.5", "claude-opus-4.8", "gemini-3.5-flash",
                    "glm-5.4", "grok-4.7", "deepseek-v4-pro", "qwen3-coder",
                    "mistral-large-3", "kimi-k2.5"):
            self.assertIn(key, names)
            card = models.model_card(cfg, key)
            self.assertTrue(card["native_tools"])
            self.assertTrue(card["fallbacks"])
            self.assertGreater(card["context"], 0)
        # Ergo is intentionally fallback-free: no silent model swap.
        ergo = models.model_card(cfg, "ergo")
        self.assertTrue(ergo["native_tools"])
        self.assertEqual(ergo["fallbacks"], [])
        # The direct CLI models remain available even if not native.
        self.assertIn("claude", names)
        self.assertIn("fable", names)
        # Default security preset uses Ergo, the seat's configured default.
        self.assertEqual(cfg["presets"]["pentest"]["model"], "ergo")

    def test_native_tool_payload_and_messages(self):
        import seat
        cfg = models.load_config()
        spec = models.resolve_model(cfg, "glm-5.4")
        reg = tools.build_registry(["shell", "browser"])
        payload = seat._native_tools_payload(spec, reg)
        self.assertEqual(len(payload), 2)
        self.assertTrue(all(x["type"] == "function" for x in payload))
        self.assertTrue(all("parameters" in x["function"] for x in payload))
        msgs = [
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "call_1", "type": "function",
                 "function": {"name": "shell", "arguments": "{}"}},
            ]},
            {"role": "tool", "tool_call_id": "call_1", "name": "shell", "content": "ok"},
        ]
        normalized = seat._http_messages(msgs)
        self.assertEqual(normalized[0]["tool_calls"][0]["id"], "call_1")
        self.assertEqual(normalized[1]["tool_call_id"], "call_1")
        # Text protocol fallback still folds tool results into user turns.
        text_msgs = seat._http_messages([{"role": "tool", "name": "shell", "content": "ok"}])
        self.assertEqual(text_msgs[0]["role"], "user")
        self.assertIn("Tool(shell) result", text_msgs[0]["content"])

    def test_fallback_resolution_is_explicit(self):
        cfg = models.load_config()
        # Force a ready-looking candidate by clearing keys for the primary and
        # adding a keyless local model with a fallback declaration.
        cfg["models"]["local-test"] = {
            "id": "local", "base_url": "http://127.0.0.1:9/v1",
            "api_key_env": None, "context": 1000, "max_tokens": 100,
            "native_tools": True, "fallbacks": [],
        }
        cfg["models"]["missing-test"] = {
            "id": "missing", "base_url": "http://127.0.0.1:9/v1",
            "api_key_env": "DEFINITELY_MISSING_KEY", "context": 1000,
            "max_tokens": 100, "native_tools": True, "fallbacks": ["local-test"],
        }
        key, spec, used = models.resolve_model_with_fallback(cfg, "missing-test", allow_fallback=True)
        self.assertEqual(key, "local-test")
        self.assertTrue(used)
        key, spec, used = models.resolve_model_with_fallback(cfg, "missing-test", allow_fallback=False)
        self.assertEqual(key, "missing-test")
        self.assertFalse(used)


class _Handler(BaseHTTPRequestHandler):
    def _send(self, body, status=200, headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/openapi.json":
            body = json.dumps({"openapi": "3.0.0", "info": {"title": "Loopback API", "version": "1"},
                               "paths": {"/api": {"get": {"responses": {"200": {}}},
                                                  "post": {"responses": {"201": {}}}}}}).encode()
            self._send(body, headers={"Content-Type": "application/json"})
        else:
            body = b"<html><body><h1>loopback</h1><a href='/api'>api</a></body></html>"
            self._send(body, headers={"Content-Type": "text/html"})

    def do_POST(self):
        role = self.headers.get("X-Role", "anon")
        body = json.dumps({"role": role, "ok": True}).encode()
        self._send(body, headers={"Content-Type": "application/json", "Set-Cookie": "session=abc; Path=/"})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    unittest.main()
