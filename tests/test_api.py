"""API tests for AgentShield Lab FastAPI endpoints and SVG badges."""

from __future__ import annotations

import os
import unittest

from fastapi.testclient import TestClient

from app.main import app


class TestAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._old_key = os.environ.pop("SANDCOVERY_API_KEY", None)
        self.client = TestClient(app)

    def tearDown(self) -> None:
        if self._old_key is not None:
            os.environ["SANDCOVERY_API_KEY"] = self._old_key

    def test_index_and_reports(self) -> None:
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn("AgentShield Lab", home.text)

        idx = self.client.get("/api/reports")
        self.assertEqual(idx.status_code, 200)
        data = idx.json()
        self.assertGreaterEqual(data["count"], 6)

        rep = self.client.get("/api/reports/leaky_weather")
        self.assertEqual(rep.status_code, 200)
        self.assertEqual(rep.json()["grade"], "F")

    def test_badge_svg(self) -> None:
        res = self.client.get("/badge/leaky_weather.svg")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers["content-type"], "image/svg+xml")
        self.assertIn("AgentShield Lab", res.text)
        self.assertIn("F 65", res.text)

    def test_scan_rejects_urls_and_requires_sandcovery_key(self) -> None:
        bad = self.client.post(
            "/api/scan",
            json={"package": "https://evil.example.com/pkg", "ecosystem": "npm"},
        )
        self.assertEqual(bad.status_code, 400)

        no_key = self.client.post(
            "/api/scan",
            json={"package": "@modelcontextprotocol/server-memory", "ecosystem": "npm"},
        )
        self.assertEqual(no_key.status_code, 503)
        self.assertIn("Live scans are off", no_key.json()["detail"])


if __name__ == "__main__":
    unittest.main()
