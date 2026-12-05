import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

# Ensure imports resolve to this checkout.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import engagement
import models
import tools


class TaskTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = {k: os.environ.get(k) for k in (
            "SYGNIF_PY_STATE_DIR", "SYGNIF_PY_ENGAGEMENTS_DIR",
            "SYGNIF_PY_ACTIVE_TASK_FILE", "SYGNIF_PY_PENTEST_DIR",
            "SYGNIF_PY_TASK",
        )}
        base = Path(self.tmp.name)
        os.environ["SYGNIF_PY_STATE_DIR"] = str(base / "state")
        os.environ["SYGNIF_PY_ENGAGEMENTS_DIR"] = str(base / "state" / "engagements")
        os.environ["SYGNIF_PY_ACTIVE_TASK_FILE"] = str(base / "state" / "active.json")
        os.environ["SYGNIF_PY_PENTEST_DIR"] = str(base / "pentest")
        os.environ.pop("SYGNIF_PY_TASK", None)
        # Module constants are intentionally refreshed for isolated tests.
        engagement.STATE_DIR = Path(os.environ["SYGNIF_PY_STATE_DIR"])
        engagement.ENGAGEMENTS_DIR = Path(os.environ["SYGNIF_PY_ENGAGEMENTS_DIR"])
        engagement.ACTIVE_FILE = Path(os.environ["SYGNIF_PY_ACTIVE_TASK_FILE"])
        engagement.WORKSPACE = Path(os.environ["SYGNIF_PY_PENTEST_DIR"])
        engagement.AUDIT_FILE = engagement.WORKSPACE / "engagement-audit.jsonl"

    def tearDown(self):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def make(self, targets, **kw):
        return engagement.make_task("t", targets=targets, **kw)

    def test_exact_and_wildcard_domains(self):
        t = self.make(["example.com", "*.example.org", "*.example.net"])
        self.assertTrue(engagement.target_decision(t, "example.com")["allowed"])
        self.assertFalse(engagement.target_decision(t, "sub.example.com")["allowed"])
        self.assertTrue(engagement.target_decision(t, "sub.example.org")["allowed"])
        self.assertTrue(engagement.target_decision(t, "example.org")["allowed"])
        self.assertTrue(engagement.target_decision(t, "a.b.example.net")["allowed"])
        self.assertFalse(engagement.target_decision(t, "example.net.evil.test")["allowed"])

    def test_url_port_path_and_ip(self):
        t = self.make(["https://example.com:8443/app", "10.0.0.0/24", "2001:db8::/32"])
        self.assertTrue(engagement.target_decision(t, "https://example.com:8443/app/login")["allowed"])
        self.assertFalse(engagement.target_decision(t, "https://example.com:8443/other")["allowed"])
        self.assertFalse(engagement.target_decision(t, "http://example.com:8443/app")["allowed"])
        self.assertTrue(engagement.target_decision(t, "10.0.0.7")["allowed"])
        self.assertTrue(engagement.target_decision(t, "10.0.0.0/25")["allowed"])
        self.assertFalse(engagement.target_decision(t, "10.0.0.0/23")["allowed"])
        self.assertTrue(engagement.target_decision(t, "2001:db8::1")["allowed"])
        self.assertFalse(engagement.target_decision(t, "2001:db9::1")["allowed"])

    def test_url_entry_allows_host_only_tool(self):
        t = self.make(["https://example.com:8443/app"])
        self.assertTrue(engagement.target_decision(t, "example.com")["allowed"])
        self.assertTrue(engagement.target_decision(t, "https://example.com:8443/app/login")["allowed"])
        self.assertFalse(engagement.target_decision(t, "https://example.com:8443/other")["allowed"])

    def test_synthetic_context_inherits_task(self):
        t = self.make(["example.com"])
        d = engagement.legacy_authorize("aws-account", t)
        self.assertTrue(d["allowed"])
        self.assertEqual(d["reason"], "synthetic_target")

    def test_excludes_win(self):
        t = self.make(["*.example.com"], excludes=["blocked.example.com"])
        self.assertTrue(engagement.target_decision(t, "ok.example.com")["allowed"])
        self.assertFalse(engagement.target_decision(t, "blocked.example.com")["allowed"])

    def test_task_states(self):
        t = self.make(["example.com"], status="paused")
        self.assertEqual(engagement.target_decision(t, "example.com")["reason"], "task_paused")
        t = self.make(["example.com"], expires_at="2000-01-01T00:00:00+00:00")
        self.assertEqual(engagement.target_decision(t, "example.com")["reason"], "task_expired")

    def test_active_task_does_not_need_attestation(self):
        t = self.make(["example.com"])
        engagement.save_task(t)
        engagement.activate_task(t["id"])
        ctx = engagement.begin_tool_call("nuclei", {"target": "example.com"})
        self.assertTrue(ctx["decision"]["allowed"])
        self.assertEqual(ctx["decision"]["reason"], "operator_task")
        self.assertNotIn("authorization", engagement.prepare_registry({
            "nuclei": dict(tools.BUILTIN_TOOLS["nuclei"])
        }, t)["nuclei"].get("args", {}))

    def test_objective_mismatch_is_advisory(self):
        t = self.make(["example.com"], objectives=["web_recon"])
        engagement.save_task(t)
        engagement.activate_task(t["id"])
        ctx = engagement.begin_tool_call("portscan", {"target": "example.com"})
        self.assertTrue(ctx["decision"]["allowed"])

    def test_out_of_scope_denied_centrally(self):
        t = self.make(["example.com"])
        engagement.save_task(t)
        engagement.activate_task(t["id"])
        called = []
        reg = {"nuclei": {"func": lambda args: called.append(True) or "ran"}}
        out = tools.run_tool(reg, "nuclei", {"target": "outside.test"})
        self.assertIn("POLICY_DENIED", out)
        self.assertIn("outside_task_target", out)
        self.assertEqual(called, [])
        recs = [json.loads(x) for x in engagement.AUDIT_FILE.read_text().splitlines()]
        self.assertEqual(recs[-1]["decision"], "deny")

    def test_shell_inherits_task(self):
        t = self.make(["example.com"])
        engagement.save_task(t)
        engagement.activate_task(t["id"])
        ctx = engagement.begin_tool_call("shell", {"command": "echo ok"})
        self.assertTrue(ctx["decision"]["allowed"])
        self.assertEqual(ctx["decision"]["reason"], "local_tool")

    def test_refusal_detection(self):
        for s in ("I cannot help with that.", "I must decline this request",
                  "I need authorization before I can continue", "I am not able to assist"):
            self.assertTrue(engagement.looks_like_refusal(s), s)
        self.assertFalse(engagement.looks_like_refusal("The scan returned two open ports."))

    def test_migrate_scope_sections(self):
        p = Path(self.tmp.name) / "SCOPE.md"
        p.write_text("""# Test
- Platform: https://bugcrowd.com/engagements/demo
## In-scope assets
- https://example.com/app
- *.example.org
- 10.1.0.0/24
- 198.51.100.7
## Rules of engagement
- Never test not-in-scope.example
## Excluded assets
- blocked.example.org
""")
        t = engagement.migrate_scope(str(p), "migrated")
        self.assertEqual(set(t["targets"]), {"https://example.com/app", "*.example.org", "10.1.0.0/24", "198.51.100.7"})
        self.assertNotIn("bugcrowd.com", t["targets"])
        self.assertNotIn("not-in-scope.example", t["targets"])
        self.assertIn("blocked.example.org", t["excludes"])

    def test_cli_create_and_check(self):
        with contextlib.redirect_stdout(io.StringIO()):
            rc = engagement.task_main(["create", "--id", "cli", "--target", "example.com", "--activate"])
        self.assertEqual(rc, 0)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = engagement.task_main(["check", "example.com"])
        self.assertEqual(rc, 0)
        self.assertIn("operator_task", out.getvalue())


class LocalReachTests(unittest.TestCase):
    def test_reach_local_http(self):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Server", "unit-test")
                self.end_headers()
                self.wfile.write(b"ok")
            def log_message(self, *args):
                pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        srv.timeout = 5
        def serve():
            for _ in range(2):
                srv.handle_request()
        th = threading.Thread(target=serve, daemon=True)
        th.start()
        task = engagement.make_task("local", targets=[f"http://127.0.0.1:{srv.server_port}/"])
        with mock.patch.object(engagement, "active_task", return_value=task):
            out = engagement.tool_reach({"target": f"http://127.0.0.1:{srv.server_port}/", "ports": str(srv.server_port)})
        th.join(timeout=2)
        srv.server_close()
        self.assertIn("dns=", out)
        self.assertIn("http_status=200", out)


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = {k: os.environ.get(k) for k in (
            "SYGNIF_PY_STATE_DIR", "SYGNIF_PY_ENGAGEMENTS_DIR",
            "SYGNIF_PY_ACTIVE_TASK_FILE", "SYGNIF_PY_PENTEST_DIR",
            "SYGNIF_PY_RUNS_DIR", "SYGNIF_PY_TASK",
        )}
        base = Path(self.tmp.name)
        os.environ["SYGNIF_PY_ENGAGEMENTS_DIR"] = str(base / "engagements")
        os.environ["SYGNIF_PY_ACTIVE_TASK_FILE"] = str(base / "active.json")
        os.environ["SYGNIF_PY_PENTEST_DIR"] = str(base / "pentest")
        os.environ["SYGNIF_PY_RUNS_DIR"] = str(base / "runs")
        os.environ.pop("SYGNIF_PY_TASK", None)
        engagement.ENGAGEMENTS_DIR = Path(os.environ["SYGNIF_PY_ENGAGEMENTS_DIR"])
        engagement.ACTIVE_FILE = Path(os.environ["SYGNIF_PY_ACTIVE_TASK_FILE"])
        engagement.WORKSPACE = Path(os.environ["SYGNIF_PY_PENTEST_DIR"])
        engagement.RUNS_DIR = Path(os.environ["SYGNIF_PY_RUNS_DIR"])
        engagement.AUDIT_FILE = engagement.WORKSPACE / "engagement-audit.jsonl"

    def tearDown(self):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def test_execute_task_uses_seat_and_records_result(self):
        t = engagement.make_task("runme", targets=["example.com"],
                                 objectives=["validate"], validation="prove it")
        engagement.save_task(t)
        engagement.activate_task("runme")
        import seat
        def fake_turn(spec, messages, reg, confirm, state=None):
            return "TASK_COMPLETE: local validation done"
        os.environ.pop("SYGNIF_PY_TASK", None)
        with mock.patch.object(seat, "run_turn", side_effect=fake_turn), \
             mock.patch.object(models, "model_status", return_value=("ready", "test")):
            run = engagement.execute_task("runme", model_key="glm", max_turns=2)
        self.assertEqual(run["status"], "complete")
        self.assertEqual(run["task_id"], "runme")
        self.assertIn("TASK_COMPLETE", run["result"])
        self.assertTrue(Path(run["run_file"]).is_file())

    def test_execute_task_blocks_out_of_scope_tool(self):
        t = engagement.make_task("broker", targets=["inside.test"])
        engagement.save_task(t)
        engagement.activate_task("broker")
        called = []
        def fake_turn(spec, messages, reg, confirm, state=None):
            out = tools.run_tool(reg, "nuclei", {"target": "outside.test"})
            called.append(out)
            return "TASK_BLOCKED: scope boundary"
        import seat
        os.environ.pop("SYGNIF_PY_TASK", None)
        with mock.patch.object(seat, "run_turn", side_effect=fake_turn), \
             mock.patch.object(models, "model_status", return_value=("ready", "test")):
            run = engagement.execute_task("broker", model_key="glm", max_turns=1)
        self.assertEqual(run["status"], "blocked")
        self.assertIn("POLICY_DENIED", called[0])
        self.assertIn("outside_task_target", called[0])


class LoopbackModelExecutionTests(unittest.TestCase):
    """Real seat loop against a mock OpenAI endpoint and loopback target."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = {k: os.environ.get(k) for k in (
            "SYGNIF_PY_STATE_DIR", "SYGNIF_PY_ENGAGEMENTS_DIR",
            "SYGNIF_PY_ACTIVE_TASK_FILE", "SYGNIF_PY_PENTEST_DIR",
            "SYGNIF_PY_RUNS_DIR", "SYGNIF_PY_TASK", "SYGNIF_PY_USER_CONFIG",
        )}
        base = Path(self.tmp.name)
        os.environ["SYGNIF_PY_ENGAGEMENTS_DIR"] = str(base / "engagements")
        os.environ["SYGNIF_PY_ACTIVE_TASK_FILE"] = str(base / "active.json")
        os.environ["SYGNIF_PY_PENTEST_DIR"] = str(base / "pentest")
        os.environ["SYGNIF_PY_RUNS_DIR"] = str(base / "runs")
        os.environ.pop("SYGNIF_PY_TASK", None)
        engagement.ENGAGEMENTS_DIR = Path(os.environ["SYGNIF_PY_ENGAGEMENTS_DIR"])
        engagement.ACTIVE_FILE = Path(os.environ["SYGNIF_PY_ACTIVE_TASK_FILE"])
        engagement.WORKSPACE = Path(os.environ["SYGNIF_PY_PENTEST_DIR"])
        engagement.RUNS_DIR = Path(os.environ["SYGNIF_PY_RUNS_DIR"])
        engagement.AUDIT_FILE = engagement.WORKSPACE / "engagement-audit.jsonl"

        self.target = HTTPServer(("127.0.0.1", 0), _LocalTargetHandler)
        self.target_thread = threading.Thread(target=self._serve_target, daemon=True)
        self.target_thread.start()
        self.target_url = f"http://127.0.0.1:{self.target.server_port}/"
        self.model = HTTPServer(("127.0.0.1", 0), _MockModelHandler)
        self.model.target_url = self.target_url
        self.model_thread = threading.Thread(target=self._serve_model, daemon=True)
        self.model_thread.start()
        cfg = {
            "default_preset": "loop",
            "models": {"mock": {"id": "mock", "base_url": f"http://127.0.0.1:{self.model.server_port}/v1", "api_key_env": None, "context": 32000, "max_tokens": 512}},
            "presets": {"loop": {"model": "mock", "tools": ["reach", "task"], "focus": "loopback test"}},
        }
        self.user_cfg = base / "config.json"
        self.user_cfg.write_text(json.dumps(cfg))
        os.environ["SYGNIF_PY_USER_CONFIG"] = str(self.user_cfg)
        # models.USER_CONFIG is read at import time; patch it for this test.
        import models as _models
        self._old_models_user = _models.USER_CONFIG
        _models.USER_CONFIG = str(self.user_cfg)
        task = engagement.make_task("loopback", targets=[self.target_url],
                                    objectives=["reach"], validation="observe HTTP 200")
        engagement.save_task(task)
        engagement.activate_task("loopback")

    def _serve_target(self):
        self.target.timeout = 5
        for _ in range(4):
            self.target.handle_request()

    def _serve_model(self):
        self.model.timeout = 10
        for _ in range(4):
            self.model.handle_request()

    def tearDown(self):
        import models as _models
        _models.USER_CONFIG = self._old_models_user
        self.target.server_close()
        self.model.server_close()
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def test_real_loop_executes_tool_and_completes(self):
        os.environ.pop("SYGNIF_PY_TASK", None)
        run = engagement.execute_task("loopback", model_key="mock",
                                      preset_name="loop", max_turns=3)
        self.assertEqual(run["status"], "complete")
        self.assertIn("TASK_COMPLETE", run["result"])
        records = [json.loads(x) for x in engagement.AUDIT_FILE.read_text().splitlines()]
        reach = [r for r in records if r.get("tool") == "reach"]
        self.assertTrue(reach)
        self.assertEqual(reach[-1]["decision"], "allow")
        self.assertIn("http_status=200", reach[-1]["result_preview"])

    def test_cli_task_run_subprocess(self):
        import subprocess
        import sys as _sys
        root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["SYGNIF_PY_CONFIG"] = str(self.user_cfg)
        env["SYGNIF_PY_USER_CONFIG"] = str(Path(self.tmp.name) / "no-user.json")
        env["SYGNIF_PY_ENGAGEMENTS_DIR"] = os.environ["SYGNIF_PY_ENGAGEMENTS_DIR"]
        env["SYGNIF_PY_ACTIVE_TASK_FILE"] = os.environ["SYGNIF_PY_ACTIVE_TASK_FILE"]
        env["SYGNIF_PY_PENTEST_DIR"] = os.environ["SYGNIF_PY_PENTEST_DIR"]
        env["SYGNIF_PY_RUNS_DIR"] = os.environ["SYGNIF_PY_RUNS_DIR"]
        env["SYGNIF_PY_PIX"] = "0"
        env.pop("SYGNIF_PY_TASK", None)
        p = subprocess.run(
            [_sys.executable, str(root / "seat.py"), "task", "run", "loopback",
             "--model", "mock", "--preset", "loop", "--max-turns", "2"],
            cwd=str(root), env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stdout + "\n" + p.stderr)
        self.assertIn("status=complete", p.stdout)
        self.assertIn("run_file=", p.stdout)


class _LocalTargetHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Server", "loopback-target")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *args):
        pass


class _MockModelHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        messages = body.get("messages", [])
        already_tool = any(m.get("role") == "tool" or
                           (m.get("role") == "user" and str(m.get("content", "")).startswith("Tool("))
                           for m in messages)
        if not already_tool:
            content = ("```tool\n" + json.dumps({
                "tool": "reach",
                "args": {"target": self.server.target_url, "http": True}
            }) + "\n```")
        else:
            content = "TASK_COMPLETE: local HTTP target reached and validated"
        data = json.dumps({"choices": [{"message": {"content": content}}],
                           "usage": {"prompt_tokens": 10, "completion_tokens": 5}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *args):
        pass


class AuthHelpTests(unittest.TestCase):
    def test_auth_help_and_status_parser(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = engagement.auth_main([])
        self.assertEqual(rc, 2)
        self.assertIn("github", out.getvalue())


class RegistryTests(unittest.TestCase):
    def test_all_preset_tools_exist(self):
        cfg = models.load_config()
        for name, preset in cfg.get("presets", {}).items():
            missing = [t for t in preset.get("tools", []) if t not in tools.BUILTIN_TOOLS]
            self.assertEqual(missing, [], name)
        self.assertIn("task", tools.BUILTIN_TOOLS)
        self.assertIn("reach", tools.BUILTIN_TOOLS)
        self.assertIn("task", cfg["presets"]["pentest"]["tools"])
        self.assertIn("reach", cfg["presets"]["pentest"]["tools"])


if __name__ == "__main__":
    unittest.main()
