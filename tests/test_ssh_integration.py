from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import paramiko

from ssh_honeypot.config import Settings
from ssh_honeypot.key_manager import load_or_create_host_key
from ssh_honeypot.secure_log import SecureJsonlWriter
from ssh_honeypot.server import HoneypotServer


class SshIntegrationTests(unittest.TestCase):
    def test_real_password_attempt_is_captured_and_rejected(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(os.environ, {}, clear=True),
        ):
            root = Path(directory)
            settings = replace(
                Settings.from_env(root),
                bind_host="127.0.0.1",
                port=0,
                host_key_bits=2048,
                handshake_timeout=3.0,
                auth_timeout=3.0,
                auth_failure_grace=0.3,
                socket_timeout=3.0,
            )
            writer = SecureJsonlWriter(
                settings.log_path,
                max_bytes=1024 * 1024,
                backup_count=2,
            )
            host_key = load_or_create_host_key(
                settings.host_key_path,
                bits=settings.host_key_bits,
            )
            server = HoneypotServer(
                settings,
                host_key,
                auth_event_callback=writer.write,
                system_event_callback=writer.write,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.assertTrue(server.ready_event.wait(5.0))
            self.assertIsNotNone(server.bound_port)

            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                with self.assertRaises(
                    (paramiko.AuthenticationException, paramiko.SSHException)
                ):
                    client.connect(
                        "127.0.0.1",
                        port=server.bound_port,
                        username="root\nFORGED",
                        password="secret\x1b[31m",
                        allow_agent=False,
                        look_for_keys=False,
                        timeout=3.0,
                        banner_timeout=3.0,
                        auth_timeout=3.0,
                    )
            finally:
                client.close()

            deadline = time.monotonic() + 3.0
            captured = None
            while time.monotonic() < deadline:
                if settings.log_path.exists():
                    for line in settings.log_path.read_text(
                        encoding="utf-8"
                    ).splitlines():
                        event = json.loads(line)
                        if event.get("event_type") == "ssh_auth_attempt":
                            captured = event
                            break
                if captured:
                    break
                time.sleep(0.05)

            server.stop()
            thread.join(timeout=5.0)

            self.assertIsNotNone(captured)
            assert captured is not None
            self.assertEqual(captured["source_ip"], "127.0.0.1")
            self.assertGreater(captured["source_port"], 0)
            self.assertEqual(captured["username"], "root\\x0aFORGED")
            self.assertEqual(captured["password"], "secret\\x1b[31m")
            self.assertEqual(captured["outcome"], "rejected")


if __name__ == "__main__":
    unittest.main()
