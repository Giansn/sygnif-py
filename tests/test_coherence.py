import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import coherence
import engagement
import models
import tools


class CoherenceTests(unittest.TestCase):
    def test_coherence_report_shape_and_registry(self):
        report = coherence.run_checks()
        self.assertIn("summary", report)
        self.assertGreaterEqual(report["summary"]["tools"], 117)
        self.assertGreaterEqual(report["summary"]["capabilities"], 40)
        self.assertFalse(report["errors"])
        names = {c["check"] for c in report["checks"]}
        for expected in ("registry_schema", "preset_integrity", "model_metadata",
                         "capability_coverage", "default_preset_core",
                         "package_engagement.py", "readme_tool_count"):
            self.assertIn(expected, names)

    def test_coherence_tool_output(self):
        out = tools.tool_coherence({"format": "json"})
        data = json.loads(out)
        self.assertIn("summary", data)
        self.assertEqual(data["summary"]["tools"], len(tools.BUILTIN_TOOLS))

    def test_commander_token_autoloads(self):
        # The live env file may exist; the important invariant is that the
        # loader returns a non-empty token when one is present and does not
        # require an exported shell variable.
        token = tools._load_commander_token()
        self.assertTrue(token)

    def test_task_runner_reports_missing_model_auth_cleanly(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        old = {k: os.environ.get(k) for k in (
            "SYGNIF_PY_ENGAGEMENTS_DIR", "SYGNIF_PY_ACTIVE_TASK_FILE",
            "SYGNIF_PY_PENTEST_DIR", "SYGNIF_PY_RUNS_DIR", "SYGNIF_PY_TASK",
        )}
        def restore():
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)
        base = Path(tmp.name)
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
        t = engagement.make_task("needs-auth", targets=["example.com"])
        engagement.save_task(t)
        engagement.activate_task("needs-auth")
        with mock.patch.object(models, "model_status", return_value=("needs-key", "set $TEST_KEY")):
            with self.assertRaises(ValueError) as ctx:
                engagement.execute_task("needs-auth", model_key="glm", max_turns=1)
        self.assertIn("not ready", str(ctx.exception))
        self.assertIn("auth model", str(ctx.exception))

    def test_runner_transport_error_is_not_success(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        old = {k: os.environ.get(k) for k in (
            "SYGNIF_PY_ENGAGEMENTS_DIR", "SYGNIF_PY_ACTIVE_TASK_FILE",
            "SYGNIF_PY_PENTEST_DIR", "SYGNIF_PY_RUNS_DIR", "SYGNIF_PY_TASK",
        )}
        def restore():
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)
        base = Path(tmp.name)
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
        t = engagement.make_task("transport", targets=["example.com"])
        engagement.save_task(t)
        engagement.activate_task("transport")
        import seat
        with mock.patch.object(models, "model_status", return_value=("ready", "test")), \
             mock.patch.object(seat, "run_turn", return_value="[endpoint HTTP 401: unauthorized]"):
            run = engagement.execute_task("transport", model_key="glm", max_turns=1)
        self.assertEqual(run["status"], "error")
        self.assertIn("401", run["result"])


if __name__ == "__main__":
    unittest.main()
