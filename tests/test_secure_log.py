from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from ssh_honeypot.secure_log import SecureJsonlWriter


class SecureLogTests(unittest.TestCase):
    def test_injection_stays_inside_one_json_line(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            writer = SecureJsonlWriter(path, max_bytes=65536, backup_count=2)
            writer.write(
                {
                    "event_type": "test",
                    "username": "root\nFORGED",
                    "password": "\x1b[31msecret",
                }
            )
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            event = json.loads(lines[0])
            self.assertEqual(event["username"], "root\\x0aFORGED")
            self.assertEqual(event["password"], "\\x1b[31msecret")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
