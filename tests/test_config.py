from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ssh_honeypot.config import ConfigError, Settings


class ConfigTests(unittest.TestCase):
    def test_default_port_is_high(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(os.environ, {}, clear=True),
        ):
            settings = Settings.from_env(Path(directory))
        self.assertEqual(settings.port, 2222)

    def test_privileged_port_is_rejected(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(os.environ, {"HONEY_PORT": "22"}, clear=True),
            self.assertRaises(ConfigError),
        ):
            Settings.from_env(Path(directory))

    def test_partial_telegram_config_is_rejected(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "123:token"}, clear=True),
            self.assertRaises(ConfigError),
        ):
            Settings.from_env(Path(directory))


if __name__ == "__main__":
    unittest.main()
