import json
import os
import sys
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app  # noqa: E402
from guardian import model_adapter  # noqa: E402

EXPECTED = json.loads((ROOT / "demo" / "expected.json").read_text(encoding="utf-8"))


class MockAdapterTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {}, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(model_adapter.MODEL_CMD_ENV, None)
        os.environ.pop(model_adapter.FORCE_MOCK_ENV, None)

    def test_demo_files_return_labelled_mock(self):
        for name in EXPECTED:
            with self.subTest(name=name):
                result = model_adapter.analyze_image(b"fake-png", name)
                self.assertEqual(result["mode"], "mock")
                self.assertTrue(result["mock_known"])
                self.assertTrue(any("MOCK" in w for w in result["warnings"]))
                self.assertEqual(result["extraction"],
                                 EXPECTED[name]["extraction"])

    def test_unknown_file_is_not_invented(self):
        result = model_adapter.analyze_image(b"fake-png", "holiday-photo.png")
        self.assertEqual(result["mode"], "mock")
        self.assertFalse(result["mock_known"])
        payload = app.analyze_payload(b"fake-png", "holiday-photo.png")
        self.assertEqual(payload["risk"]["risk_level"], "unknown")
        self.assertIsNone(payload["risk"]["risk_score"])


class DemoExpectationTests(unittest.TestCase):
    """Ground truth in demo/expected.json must score as documented (mock path)."""

    def test_each_demo_matches_expected_risk(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(model_adapter.MODEL_CMD_ENV, None)
            for name, entry in EXPECTED.items():
                with self.subTest(name=name):
                    payload = app.analyze_payload(b"fake-png", name)
                    self.assertEqual(payload["mode"], "mock")
                    self.assertEqual(payload["risk"]["risk_level"],
                                     entry["expected_risk_level"])
                    self.assertEqual(
                        {r["code"] for r in payload["risk"]["reasons"]},
                        set(entry["expected_reason_codes"]))


class HttpEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}") as response:
            return response.status, response.read()

    def test_health_and_index(self):
        status, body = self._get("/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")
        status, body = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn(b"Screenshot Guardian", body)
        self.assertIn(b"MOCK MODE", body)

    def test_analyze_demo1_raw_bytes(self):
        image = (ROOT / "demo" / "demo1_fake_bank_email.png").read_bytes()
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/analyze", data=image, method="POST",
            headers={"Content-Type": "image/png",
                     "X-Filename": "demo1_fake_bank_email.png"})
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(model_adapter.MODEL_CMD_ENV, None)
            with urllib.request.urlopen(request) as response:
                payload = json.loads(response.read())
        self.assertEqual(payload["mode"], "mock")
        self.assertEqual(payload["risk"]["risk_level"], "critical")
        self.assertTrue(payload["risk"]["reasons"])

    def test_analyze_empty_body_rejected(self):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/analyze", data=b"", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(request)
        self.assertEqual(ctx.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
