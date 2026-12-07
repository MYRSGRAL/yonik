"""UI-смок не наследует системную шину окружения разработчика."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import desktop_ui_smoke  # noqa: E402


class Launched(Exception):
    """Останавливает execute() на запуске GUI и уносит его окружение."""

    def __init__(self, env: dict[str, str]) -> None:
        super().__init__("launch")
        self.env = env


def launch_env(root: Path, system_bus: str | None) -> dict[str, str]:
    def launch(*_args: object, **kwargs: object) -> None:
        raise Launched(kwargs["env"])  # type: ignore[arg-type]

    with mock.patch.object(desktop_ui_smoke.subprocess, "Popen", launch):
        try:
            desktop_ui_smoke.execute(
                Path("/nonexistent/yonik-desktop"),
                root,
                [],
                root,
                "1",
                system_bus=system_bus,
            )
        except Launched as launched:
            return launched.env
    raise AssertionError("execute() не запустил GUI")


class SystemBusTests(unittest.TestCase):
    def test_inherited_system_bus_is_replaced_with_missing_socket(self) -> None:
        real = "unix:path=/run/dbus/system_bus_socket"
        with (
            tempfile.TemporaryDirectory() as temporary,
            mock.patch.dict(os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": real}),
        ):
            root = Path(temporary)
            env = launch_env(root, None)
            self.assertEqual(
                env["DBUS_SYSTEM_BUS_ADDRESS"], f"unix:path={root / 'no-system-bus'}"
            )
            self.assertFalse((root / "no-system-bus").exists())

    def test_explicit_private_bus_is_used(self) -> None:
        private = "unix:path=/tmp/yonik-fixture-bus"
        with tempfile.TemporaryDirectory() as temporary:
            env = launch_env(Path(temporary), private)
        self.assertEqual(env["DBUS_SYSTEM_BUS_ADDRESS"], private)


if __name__ == "__main__":
    unittest.main()
