from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import paramiko

from ssh_honeypot.cli import _refuse_privileged_execution
from ssh_honeypot.config import Settings
from ssh_honeypot.server import CaptureAndRejectServer


class FailureClosedTests(unittest.TestCase):
    def test_root_execution_is_refused(self) -> None:
        with (
            patch("ssh_honeypot.cli.os.name", "posix"),
            patch("ssh_honeypot.cli.os.geteuid", return_value=0),
            self.assertRaises(PermissionError),
        ):
            _refuse_privileged_execution()

    def test_log_failure_still_returns_auth_failed(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(os.environ, {}, clear=True),
        ):
            settings = Settings.from_env(Path(directory))

        def failing_callback(event: dict[str, object]) -> None:
            raise OSError("simulated disk failure")

        attempt_event = threading.Event()
        interface = CaptureAndRejectServer(
            source_ip="127.0.0.1",
            source_port=45000,
            settings=settings,
            transport=SimpleNamespace(remote_version="SSH-2.0-test"),
            event_callback=failing_callback,
            attempt_event=attempt_event,
        )

        result = interface.check_auth_password("root", "secret")
        self.assertEqual(result, paramiko.AUTH_FAILED)
        self.assertTrue(attempt_event.is_set())


if __name__ == "__main__":
    unittest.main()
