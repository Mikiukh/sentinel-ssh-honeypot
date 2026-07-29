from __future__ import annotations

import unittest

from ssh_honeypot.alerts import (
    build_discord_payload,
    build_telegram_payload,
    validate_discord_webhook,
)

EVENT = {
    "username": "@everyone`",
    "password": "<@123>_*",
    "source_ip": "127.0.0.1",
    "source_port": 44444,
    "client_version": "SSH-2.0-test",
    "timestamp_utc": "2026-07-29T00:00:00.000000Z",
    "event_id": "event-1",
}


class AlertTests(unittest.TestCase):
    def test_discord_payload_disables_mentions(self) -> None:
        payload = build_discord_payload(EVENT)
        self.assertEqual(payload["allowed_mentions"]["parse"], [])
        fields = payload["embeds"][0]["fields"]
        self.assertNotIn("@everyone", fields[1]["value"])

    def test_telegram_payload_neutralizes_mentions(self) -> None:
        payload = build_telegram_payload(EVENT, "-100123")
        self.assertNotIn("@everyone", payload["text"])
        self.assertIn("＠everyone", payload["text"])

    def test_discord_rejects_non_official_host(self) -> None:
        with self.assertRaises(ValueError):
            validate_discord_webhook(
                "https://example.com/api/webhooks/123/abcdefghijklmnopqrstuvwxyz"
            )


if __name__ == "__main__":
    unittest.main()
