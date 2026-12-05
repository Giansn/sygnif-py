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
import browser_workflows
import deep_workflows
import engagement
import tools


class DeepWorkflowTests(unittest.TestCase):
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
        for mod in (advanced_tools, browser_workflows, deep_workflows):
            mod.WORKSPACE = engagement.WORKSPACE
            if hasattr(mod, "EVIDENCE_DIR"):
                mod.EVIDENCE_DIR = mod.WORKSPACE / "evidence"
            if hasattr(mod, "CI_DIR"):
                mod.CI_DIR = mod.WORKSPACE / "ci"
            if hasattr(mod, "SSRF_DIR"):
                mod.SSRF_DIR = mod.WORKSPACE / "ssrf-workflows"
        self.server = HTTPServer(("127.0.0.1", 0), _DeepHandler)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        t = engagement.make_task("deep", targets=[self.url, "*.example.test"])
        engagement.save_task(t)
        engagement.activate_task("deep")

    def _serve(self):
        self.server.timeout = 10
        for _ in range(80):
            try:
                self.server.handle_request()
            except OSError:
                break

    def tearDown(self):
        self.server.server_close()
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def test_oauth_oidc_discovery(self):
        out = tools.run_tool(tools.BUILTIN_TOOLS, "oauth_oidc_audit",
                             {"target": self.url, "save_evidence": False})
        data = json.loads(out)
        self.assertEqual(data["checks"]["pkce_supported"], True)
        self.assertEqual(data["jwks"]["key_count"], 1)
        self.assertIn("issuer", data["checks"])

    def test_api_fuzz_baseline_and_cases(self):
        out = tools.run_tool(tools.BUILTIN_TOOLS, "api_fuzz",
                             {"url": self.url + "/api/items", "method": "POST",
                              "body": {"input": "FUZZ"}, "max_cases": 6,
                              "save_evidence": False})
        data = json.loads(out)
        self.assertEqual(data["cases"], 6)
        self.assertIn("baseline", data)
        self.assertEqual(len(data["results"]), 6)
        self.assertIn("anomalies", data)

    def test_race_test(self):
        out = tools.run_tool(tools.BUILTIN_TOOLS, "race_test",
                             {"url": self.url + "/api/race", "count": 6,
                              "save_evidence": False})
        data = json.loads(out)
        self.assertEqual(data["count"], 6)
        self.assertEqual(len(data["results"]), 6)
        self.assertIn("statuses", data)

    def test_graphql_audit(self):
        out = tools.run_tool(tools.BUILTIN_TOOLS, "graphql_audit",
                             {"url": self.url + "/graphql", "save_evidence": False})
        data = json.loads(out)
        self.assertIn("introspection appears enabled", data["observations"])
        self.assertIn("array batching accepted", data["observations"])
        self.assertIn("GET queries accepted", data["observations"])

    def test_ssrf_knowledge_payloads_workflow(self):
        kb = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "ssrf_playbook", {"section": "workflow"}))
        self.assertIn("workflow", kb)
        self.assertGreaterEqual(len(kb["workflow"]), 5)
        payloads = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "ssrf_payloads",
                                             {"host": "example.test", "port": 8080,
                                              "callback": "http://127.0.0.1:9999/cb"}))
        fams = payloads["families"]
        self.assertIn("loopback_variants", fams)
        self.assertIn("cloud_metadata", fams)
        self.assertIn("parser_differentials", fams)
        self.assertIn("blind_workflow", fams)
        blind = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "ssrf_workflow",
                                          {"url": self.url, "mode": "blind"}))
        self.assertIn("nonce", blind)
        self.assertIn("http", blind)
        disc = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "ssrf_workflow",
                                         {"url": self.url + "/", "mode": "discover"}))
        self.assertIn("likely_parameters", disc)

    def test_ci_pipeline_and_supply_chain(self):
        templates = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "ci_pipeline", {"action": "list"}))
        self.assertIn("github-security", templates["templates"])
        written = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "ci_pipeline",
                                            {"action": "write", "name": "github-security"}))
        path = Path(written["path"])
        self.assertTrue(path.is_file())
        verify = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "ci_pipeline",
                                           {"action": "verify", "path": str(path)}))
        self.assertTrue(all(verify["checks"].values()))
        project = Path(self.tmp.name) / "project"
        project.mkdir()
        (project / "package.json").write_text("{}")
        (project / ".env").write_text("SECRET=x")
        (project / "Dockerfile").write_text("FROM alpine:latest\nRUN echo hi\n")
        wf = project / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("jobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n")
        audit = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "supply_chain_audit",
                                          {"path": str(project)}))
        names = {c["check"]: c["ok"] for c in audit["checks"]}
        self.assertFalse(names["lockfile:package.json"])
        self.assertFalse(names["no_secret_files:*.env"])
        self.assertFalse(names["actions_pinned_by_sha"])
        self.assertFalse(names["dockerfile_hygiene"])

    def test_provenance_and_bootstrap_status(self):
        f = Path(self.tmp.name) / "artifact.txt"
        f.write_text("hello")
        out = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "provenance_check",
                                        {"artifact": str(f)}))
        self.assertEqual(out["checks"]["local"]["sha256"],
                         __import__("hashlib").sha256(b"hello").hexdigest())
        status = json.loads(tools.run_tool(tools.BUILTIN_TOOLS, "runtime_bootstrap",
                                           {"action": "status"}))
        self.assertTrue(any(s["name"] == "commander_service" for s in status["steps"]))
        self.assertTrue(any(s["name"] == "playwright" for s in status["steps"]))

    def test_browser_flow_playwright(self):
        if not (browser_workflows._find_playwright_dir() and browser_workflows._find_chrome()):
            self.skipTest("playwright or chrome unavailable")
        out = tools.run_tool(tools.BUILTIN_TOOLS, "browser_flow", {
            "url": self.url + "/", "actions": [
                {"op": "eval", "expression": "document.title"},
                {"op": "click", "selector": "#go"},
                {"op": "wait_for_selector", "selector": "#result"},
                {"op": "eval", "expression": "document.querySelector('#result').textContent"},
            ], "screenshot": str(Path(self.tmp.name) / "shot.png"),
            "har_path": str(Path(self.tmp.name) / "flow.har"),
            "save_evidence": False, "timeout": 30,
        })
        data = json.loads(out)
        self.assertTrue(data.get("ok"), data.get("error") or data.get("stderr"))
        self.assertTrue(Path(data["har"]).is_file())
        self.assertTrue(Path(data["screenshot"]).is_file())
        values = [s.get("value") for s in data.get("steps", []) if s.get("label") == "eval"]
        self.assertIn("clicked", values)
        self.assertTrue(any(r.get("url", "").endswith("/api") for r in data.get("responses", [])))


class _DeepHandler(BaseHTTPRequestHandler):
    def _send(self, body, status=200, ctype="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/.well-known/openid-configuration":
            base = f"http://127.0.0.1:{self.server.server_port}"
            self._send({"issuer": base, "authorization_endpoint": base + "/auth",
                        "token_endpoint": base + "/token", "userinfo_endpoint": base + "/userinfo",
                        "jwks_uri": base + "/jwks", "code_challenge_methods_supported": ["S256"],
                        "response_types_supported": ["code"],
                        "grant_types_supported": ["authorization_code"],
                        "token_endpoint_auth_methods_supported": ["client_secret_basic"]})
        elif self.path == "/jwks":
            self._send({"keys": [{"kid": "k1", "alg": "RS256", "kty": "RSA"}]})
        elif self.path.startswith("/api/items"):
            self._send({"items": [1, 2, 3]})
        elif self.path == "/api":
            self._send({"ok": True})
        elif self.path.startswith("/graphql"):
            self._send({"data": {"__typename": "Query"}})
        else:
            self._send("<html><head><title>deep</title></head><body>"
                       "<form action='/api/fetch'><input name='webhook'></form>"
                       "<button id='go' onclick=\"fetch('/api').then(()=>document.querySelector('#result').textContent='clicked')\">Go</button>"
                       "<div id='result'>waiting</div></body></html>", ctype="text/html")

    def do_POST(self):
        if self.path == "/graphql":
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length) or b"{}"
            try:
                req = json.loads(body)
            except Exception:
                req = {}
            if isinstance(req, list):
                self._send([{"data": {"__typename": "Query"}}, {"data": {"__typename": "Query"}}])
            elif "__schema" in str(req):
                self._send({"data": {"__schema": {"queryType": {"name": "Query"}, "types": []}}})
            else:
                self._send({"data": {"__typename": "Query"}})
            return
        if self.path == "/api/items":
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length) or b"{}"
            try:
                data = json.loads(body)
                val = str(data.get("input", ""))
            except Exception:
                val = ""
            if "A" * 100 in val:
                self._send({"error": "oversized"}, status=500)
            else:
                self._send({"ok": True, "echo": val})
            return
        if self.path == "/api/race":
            self._send({"ok": True})
            return
        self._send({"ok": True})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    unittest.main()
