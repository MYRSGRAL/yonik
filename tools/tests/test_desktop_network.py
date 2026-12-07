"""Схема и лимит trace GUI smoke."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import desktop_smoke as smoke  # noqa: E402


class DesktopTraceTests(unittest.TestCase):
    def test_trace_accepts_only_boolean_lifecycle_metadata(self) -> None:
        smoke.validate_trace_metadata(
            [{"closed": False, "window_visible": True, "tray_available": False}]
        )
        for key in ("window_visible", "tray_available", "system_busy"):
            for value in ("secret", 1, None, {}):
                with (
                    self.subTest(key=key, value=value),
                    self.assertRaises(RuntimeError),
                ):
                    smoke.validate_trace_metadata([{key: value}])
        with self.assertRaises(RuntimeError):
            smoke.validate_trace_metadata([{"credentials": "secret"}])

    def test_trace_accepts_only_known_tray_states(self) -> None:
        for state in sorted(smoke.TRAY_STATES):
            with self.subTest(state=state):
                smoke.validate_trace_metadata(
                    [{"status": "TunnelStarting", "tray_state": state}]
                )
        # Снятые статусы локального прокси и текст меню в trace не допускаются.
        for value in ("Connected", "Limited", "Подключено", None, 1, {}):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                smoke.validate_trace_metadata([{"tray_state": value}])

    def test_trace_accepts_only_known_connectivity_and_display_status(self) -> None:
        for value in (None, *sorted(smoke.CONNECTIVITY)):
            with self.subTest(connectivity=value):
                smoke.validate_trace_metadata([{"connectivity": value}])
        for value in sorted(smoke.DISPLAY_STATUSES):
            with self.subTest(display_status=value):
                smoke.validate_trace_metadata([{"display_status": value}])
        # Текст статуса и снятые строки в trace не допускаются.
        for key, value in (
            ("connectivity", "Подключено"),
            ("connectivity", 1),
            ("display_status", "Подключено"),
            ("display_status", "TunnelStarting"),
            ("display_status", None),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                smoke.validate_trace_metadata([{key: value}])

    def test_trace_accepts_only_known_network_locks(self) -> None:
        for lock in (None, *sorted(smoke.NETWORK_LOCKS)):
            with self.subTest(lock=lock):
                smoke.validate_trace_metadata([{"network_lock": lock}])
        for value in ("Сеть заблокирована", "secret", 1, {}):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                smoke.validate_trace_metadata([{"network_lock": value}])

    def test_trace_is_bounded_and_ignores_incomplete_last_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace"
            path.write_bytes(b'{"closed":false}\n{"closed":')
            self.assertEqual(smoke.read_trace(path), [{"closed": False}])
            path.write_bytes(b"x" * (smoke.TRACE_LIMIT + 1))
            with self.assertRaises(RuntimeError):
                smoke.read_trace(path)


if __name__ == "__main__":
    unittest.main()
