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
        for key in ("window_visible", "tray_available"):
            for value in ("secret", 1, None, {}):
                with (
                    self.subTest(key=key, value=value),
                    self.assertRaises(RuntimeError),
                ):
                    smoke.validate_trace_metadata([{key: value}])
        with self.assertRaises(RuntimeError):
            smoke.validate_trace_metadata([{"credentials": "secret"}])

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
