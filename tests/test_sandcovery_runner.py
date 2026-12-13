"""Unit tests for the Sandcovery runner lifecycle and secret isolation."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace
import unittest

from agentshield.runners.sandcovery import run_sandcovery_scan


class _FakeSandboxes:
    def __init__(self, fail_on_worker: bool = False) -> None:
        self.created_kwargs: dict | None = None
        self.exec_calls: list[dict] = []
        self.written_files: list[tuple[str, str]] = []
        self.destroyed_ids: list[str] = []
        self.fail_on_worker = fail_on_worker

    def create(self, **kwargs):
        self.created_kwargs = kwargs
        return SimpleNamespace(id="sbx_test_123")

    def write_file(self, sandbox_id: str, path: str, content: bytes):
        self.written_files.append((sandbox_id, path))
        return SimpleNamespace(path=path)

    def exec(self, sandbox_id: str, command: str, **options):
        self.exec_calls.append({"sandbox_id": sandbox_id, "command": command, "options": options})
        if "worker.py" in command:
            if self.fail_on_worker:
                raise RuntimeError("Simulated sandbox exec crash")
            fake_report = {
                "id": "demo-pkg",
                "target": {"name": "demo-pkg", "cmd": "npx", "args": [], "source": "community", "planted": False},
                "scanned_at": "2026-12-13T12:00:00Z",
                "duration_s": 5.0,
                "tools": [],
                "findings": [],
            }
            return SimpleNamespace(exit_code=0, stdout="noise log\n" + json.dumps(fake_report), stderr="")
        return SimpleNamespace(exit_code=0, stdout="", stderr="")

    def destroy(self, sandbox_id: str):
        self.destroyed_ids.append(sandbox_id)
        return SimpleNamespace(id=sandbox_id)


class _FakeClient:
    def __init__(self, fail_on_worker: bool = False) -> None:
        self.sandboxes = _FakeSandboxes(fail_on_worker=fail_on_worker)
        self.closed = False

    def close(self) -> None:
        self.closed = True


class TestSandcoveryRunner(unittest.TestCase):
    def setUp(self) -> None:
        self._old_env = dict(os.environ)
        os.environ["SANDCOVERY_API_KEY"] = "ak_secret_should_not_enter_sandbox"
        os.environ["GEMINI_API_KEY"] = "gem_secret_should_not_enter_sandbox"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._old_env)

    def test_lifecycle_and_no_real_secrets_in_sandbox(self) -> None:
        fake = _FakeClient()
        steps: list[str] = []
        target = {
            "id": "demo-pkg",
            "name": "demo-pkg",
            "cmd": "npx",
            "args": ["-y", "demo-pkg"],
            "source": "community",
            "planted": False,
        }
        report = run_sandcovery_scan(
            target,
            progress_cb=steps.append,
            client_factory=lambda _key: fake,
        )

        self.assertEqual(report["runner"], "sandcovery")
        self.assertEqual(report["id"], "demo-pkg")
        self.assertEqual(fake.sandboxes.destroyed_ids, ["sbx_test_123"])
        self.assertTrue(fake.closed)
        self.assertIn("Creating sandbox", steps)
        self.assertIn("Probing tools", steps)

        # Ensure no real secrets were passed in sandbox create or exec options
        create_blob = json.dumps(fake.sandboxes.created_kwargs)
        self.assertNotIn("ak_secret_should_not_enter_sandbox", create_blob)
        self.assertNotIn("gem_secret_should_not_enter_sandbox", create_blob)
        for call in fake.sandboxes.exec_calls:
            blob = json.dumps(call)
            self.assertNotIn("ak_secret_should_not_enter_sandbox", blob)
            self.assertNotIn("gem_secret_should_not_enter_sandbox", blob)

    def test_sandbox_destroyed_on_error(self) -> None:
        fake = _FakeClient(fail_on_worker=True)
        target = {"id": "demo", "name": "demo", "cmd": "npx", "args": [], "source": "community", "planted": False}
        with self.assertRaises(RuntimeError):
            run_sandcovery_scan(target, client_factory=lambda _key: fake)
        self.assertEqual(fake.sandboxes.destroyed_ids, ["sbx_test_123"])
        self.assertTrue(fake.closed)


if __name__ == "__main__":
    unittest.main()
