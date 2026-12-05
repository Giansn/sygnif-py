import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import models


class ModelEnvTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.state = self.home / ".sygnif"
        self.state.mkdir()
        self.old = {k: os.environ.get(k) for k in (
            "SYGNIF_PY_HOME", "SYGNIF_PY_OWNER", "SUDO_USER",
            "AWS_BEARER_TOKEN_BEDROCK", "GLM_API_KEY", "OPENROUTER_API_KEY",
        )}
        os.environ.pop("SYGNIF_PY_HOME", None)
        for key in ("AWS_BEARER_TOKEN_BEDROCK", "GLM_API_KEY", "OPENROUTER_API_KEY"):
            os.environ.pop(key, None)

    def tearDown(self):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def test_bedrock_env_file_loads_without_export(self):
        (self.state / "bedrock.env").write_text("AWS_BEARER_TOKEN_BEDROCK=secret-token\n")
        (self.state / "ergo.env").symlink_to("bedrock.env")
        with mock.patch.object(models, "_owner_home", return_value=str(self.home)):
            value, source = models.credential_from_file("AWS_BEARER_TOKEN_BEDROCK", "ergo")
            self.assertEqual(value, "secret-token")
            self.assertTrue(source.endswith("ergo.env"))
            cfg = models.load_config()
            spec = models.resolve_model(cfg, "ergo")
            self.assertEqual(spec["api_key"], "secret-token")
            self.assertEqual(models.model_status(cfg, "ergo")[0], "ready")

    def test_export_prefix_is_accepted(self):
        (self.state / "glm.env").write_text("export GLM_API_KEY='glm-secret'\n")
        with mock.patch.object(models, "_owner_home", return_value=str(self.home)):
            value, source = models.credential_from_file("GLM_API_KEY", "glm")
            self.assertEqual(value, "glm-secret")
            self.assertTrue(source.endswith("glm.env"))

    def test_environment_wins_over_file(self):
        (self.state / "openrouter.env").write_text("OPENROUTER_API_KEY=file-secret\n")
        os.environ["OPENROUTER_API_KEY"] = "env-secret"
        with mock.patch.object(models, "_owner_home", return_value=str(self.home)):
            spec = models.resolve_model(models.load_config(), "openrouter-free")
            self.assertEqual(spec["api_key"], "env-secret")
            self.assertEqual(spec["api_key_source"], "environment")

    def test_load_model_env_does_not_override_environment(self):
        (self.state / "glm.env").write_text("GLM_API_KEY=file-secret\n")
        os.environ["GLM_API_KEY"] = "env-secret"
        with mock.patch.object(models, "_owner_home", return_value=str(self.home)):
            models.load_model_env("glm")
            self.assertEqual(os.environ["GLM_API_KEY"], "env-secret")

    def test_ergo_request_fields_present(self):
        cfg = models.load_config()
        spec = models.resolve_model(cfg, "ergo")
        self.assertEqual(spec["id"], "global.amazon.ergo-1.0")
        self.assertEqual(spec["token_param"], "max_completion_tokens")
        self.assertEqual(spec["extra_body"], {"reasoning_effort": "medium"})
        self.assertTrue(spec["native_tools"])
        self.assertIn("bedrock-runtime.eu-central-1.amazonaws.com", spec["base_url"])


if __name__ == "__main__":
    unittest.main()


class ModelRetryTests(unittest.TestCase):
    def test_retry_delay_honors_retry_after(self):
        import seat
        self.assertEqual(seat._retry_delay(1, {"Retry-After": "2"}), 2.0)
        self.assertLessEqual(seat._retry_delay(20), seat.HTTP_RETRY_MAX)
        self.assertEqual(seat._retry_delay(1, {"Retry-After": "invalid"}), seat.HTTP_RETRY_BASE)

    def test_request_retries_429_then_succeeds(self):
        import io
        import urllib.error
        import seat
        calls = {"n": 0}
        class Resp:
            def __init__(self):
                self.status = 200
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return b'{"choices":[{"message":{"content":"ok"}}]}'
        def fake_urlopen(req, timeout=0):
            calls["n"] += 1
            if calls["n"] < 3:
                raise urllib.error.HTTPError(req.full_url, 429, "rate limited",
                                             {"Retry-After": "0"}, io.BytesIO(b'{"error":"rate"}'))
            return Resp()
        with mock.patch.object(seat.urllib.request, "urlopen", side_effect=fake_urlopen), \
             mock.patch.object(seat.time, "sleep", return_value=None):
            resp, err, code = seat._request_with_retries(
                seat.urllib.request.Request("http://example.invalid/v1/chat/completions"), 1)
        self.assertEqual(calls["n"], 3)
        self.assertEqual(err, "")
        self.assertEqual(code, 0)
        self.assertIsNotNone(resp)

    def test_request_non_retryable_returns_error(self):
        import io
        import urllib.error
        import seat
        def fake_urlopen(req, timeout=0):
            raise urllib.error.HTTPError(req.full_url, 401, "unauthorized", {},
                                         io.BytesIO(b'{"error":"no auth"}'))
        with mock.patch.object(seat.urllib.request, "urlopen", side_effect=fake_urlopen), \
             mock.patch.object(seat.time, "sleep", return_value=None):
            resp, err, code = seat._request_with_retries(
                seat.urllib.request.Request("http://example.invalid/v1/chat/completions"), 1)
        self.assertIsNone(resp)
        self.assertEqual(code, 401)
        self.assertIn("HTTP 401", err)
