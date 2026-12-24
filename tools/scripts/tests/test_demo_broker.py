#!/usr/bin/env python3
"""Regression tests for the demo broker auth/expiry helpers."""
import importlib.util
from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "tools/demo/broker.py"


def load_module():
    spec = importlib.util.spec_from_file_location("demo_broker", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BROKER = load_module()


class BrokerHelperTests(unittest.TestCase):
    def test_origin_matching(self):
        self.assertTrue(BROKER.origin_allowed(None))
        self.assertTrue(BROKER.origin_allowed(BROKER.ORIGIN))
        self.assertTrue(BROKER.origin_allowed(BROKER.ORIGIN + "/"))
        self.assertFalse(BROKER.origin_allowed("https://evil.example"))

    def test_qemu_path_escapes_commas(self):
        self.assertEqual(BROKER.qemu_path("/tmp/a,b/c"), "/tmp/a,,b/c")

    def test_token_compare_is_constant_time_and_handles_non_ascii(self):
        self.assertTrue(BROKER.token_matches("abc123", "abc123"))
        self.assertFalse(BROKER.token_matches("abc123", "abc124"))
        self.assertFalse(BROKER.token_matches("abc", "é"))

    def test_expiry_uses_assignment_time_for_connect_grace(self):
        now = 10_000.0
        base = {
            "assigned": True,
            "created": now - 500,
            "assigned_at": now - 5,
            "last_seen": now,
            "ws_closed_at": None,
            "ws_opened": False,
        }
        # A guest that waited in the warm pool must get the full connect
        # grace measured from assignment, not from its pool creation time.
        self.assertIsNone(BROKER.expiry_reason(base, now))
        base["assigned_at"] = now - BROKER.CONNECT_GRACE - 1
        self.assertEqual(BROKER.expiry_reason(base, now), "connect-grace")

        opened = dict(base, assigned_at=now, ws_opened=True, last_seen=now - BROKER.TTL - 1)
        self.assertEqual(BROKER.expiry_reason(opened, now), "ttl")
        closed = dict(base, assigned_at=now, ws_opened=True, last_seen=now,
                      ws_closed_at=now - BROKER.IDLE_GRACE - 1)
        self.assertEqual(BROKER.expiry_reason(closed, now), "idle-grace")
        closed["ws_closed_at"] = now - 1
        self.assertIsNone(BROKER.expiry_reason(closed, now))

        pooled = {
            "assigned": False,
            "created": now - BROKER.POOL_MAX_AGE - 1,
            "assigned_at": None,
            "last_seen": now - BROKER.POOL_MAX_AGE - 1,
            "ws_closed_at": None,
            "ws_opened": False,
        }
        self.assertEqual(BROKER.expiry_reason(pooled, now), "pool-age")
        pooled["created"] = now - 10
        self.assertIsNone(BROKER.expiry_reason(pooled, now))

    def test_websocket_origin_header_parsing_is_case_insensitive(self):
        head = (b"GET /websockify/0-token HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"oRiGiN: https://api.strat9-os.org\r\n\r\n")
        self.assertEqual(BROKER._header_origin(head), "https://api.strat9-os.org")
        self.assertIsNone(BROKER._header_origin(b"GET / HTTP/1.1\r\n\r\n"))


if __name__ == "__main__":
    unittest.main()
