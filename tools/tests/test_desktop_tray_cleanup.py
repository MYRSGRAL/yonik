"""Отказ preflight не оставляет запущенный GLib loop."""

import importlib.util
import sys
import tempfile
import types
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
SPEC = importlib.util.spec_from_file_location(
    "tray_cleanup_subject", TOOLS / "desktop_tray_smoke.py"
)
assert SPEC and SPEC.loader
tray = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tray)


class TrayCleanupTests(unittest.TestCase):
    def test_existing_output_does_not_leave_started_loop(self) -> None:
        self.check_cleanup(False)

    def test_remove_failure_still_stops_loop(self) -> None:
        self.check_cleanup(True)

    def check_cleanup(self, remove_failure: bool) -> None:
        service = types.ModuleType("dbus.service")

        class Object:
            def __init__(self, *args: object) -> None:
                pass

        Object.remove_from_connection = mock.Mock(
            side_effect=RuntimeError("remove failed") if remove_failure else None
        )
        service.Object = Object
        service.BusName = mock.Mock()

        def method_decorator(*args: object, **kwargs: object) -> Callable:
            def identity(method: Callable) -> Callable:
                return method

            return identity

        service.method = method_decorator
        dbus = types.ModuleType("dbus")
        dbus.service = service
        dbus.SessionBus = mock.Mock()
        glib_mainloop = types.ModuleType("dbus.mainloop.glib")
        glib_mainloop.DBusGMainLoop = mock.Mock()
        repository = types.ModuleType("gi.repository")
        repository.GLib = mock.Mock()
        loop = repository.GLib.MainLoop.return_value
        modules = {
            "dbus": dbus,
            "dbus.service": service,
            "dbus.mainloop": types.ModuleType("dbus.mainloop"),
            "dbus.mainloop.glib": glib_mainloop,
            "gi": types.ModuleType("gi"),
            "gi.repository": repository,
        }
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.dict(sys.modules, modules),
            mock.patch.object(tray.threading, "Thread") as thread,
        ):
            thread.return_value.is_alive.return_value = False
            output = Path(directory) / "new" if remove_failure else Path(directory)
            with mock.patch.object(
                tray.tempfile,
                "TemporaryDirectory",
                side_effect=RuntimeError("fixture failed"),
            ):
                with self.assertRaises((FileExistsError, RuntimeError)):
                    tray.active(Path("unused-binary"), output)
            self.assertTrue(
                not thread.return_value.start.called
                or (loop.quit.called and thread.return_value.join.called),
                "ошибка до try/finally оставила GLib thread без cleanup",
            )


class ActiveScenarioTests(unittest.TestCase):
    def test_hidden_step_follows_close_of_connected_session(self) -> None:
        steps = tray.tray_steps("http://127.0.0.1:9/")
        close = steps[tray.HIDDEN_STEP - 1]
        self.assertEqual(close["ui"], {"action": "close"})
        self.assertEqual(close["when"]["status"], "TunnelStarting")
        self.assertEqual(close["when"]["tray_state"], "connected")
        # «Подключено» только после проверки связности (ADR-021).
        self.assertEqual(close["when"]["display_status"], "connected")

    def test_offline_session_waits_for_failed_connectivity_check(self) -> None:
        steps = tray.tray_steps("http://127.0.0.1:9/", online=False)
        close = steps[tray.HIDDEN_STEP - 1]
        self.assertEqual(close["ui"], {"action": "close"})
        self.assertEqual(close["when"]["tray_state"], "attention")
        self.assertEqual(close["when"]["display_status"], "no_internet")

    def test_disconnect_is_stop_and_unlock_without_manual_unlock(self) -> None:
        # ADR-018: после «Отключить» сценарий не ждёт VerifiedRules и не шлёт
        # system_unlock сам; блокировку снимает только «Отключить» трея.
        steps = tray.tray_steps("http://127.0.0.1:9/")
        self.assertFalse(
            any(
                step.get("command", {}).get("command") == "system_unlock"
                for step in steps
            )
        )
        self.assertFalse(
            any(step["when"].get("status") == "VerifiedRules" for step in steps)
        )
        disconnects = [
            index
            for index, step in enumerate(steps)
            if step.get("ui") == {"action": "menuDisconnect"}
        ]
        self.assertEqual(len(disconnects), 2)
        locked = steps[disconnects[1]]["when"]
        self.assertEqual(locked["network_lock"], "network_unlock_failed")
        self.assertEqual(locked["can_stop"], False)
        self.assertEqual(locked["tray_state"], "attention")
        unlocked = steps[disconnects[1] + 1]["when"]
        self.assertEqual(unlocked["tray_state"], "disconnected")
        self.assertIsNone(unlocked["network_lock"])

    def test_trace_requires_tray_to_follow_system_status(self) -> None:
        events = [
            {"status": "TunnelStarting", "tray_state": "pending", "step": 4},
            {
                "status": "TunnelStarting",
                "connectivity": "checking",
                "tray_state": "pending",
                "step": 4,
            },
            {
                "status": "TunnelStarting",
                "connectivity": "online",
                "tray_state": "connected",
                "step": 5,
            },
            {"status": "Stopping", "tray_state": "pending", "step": 7},
            {
                "status": "Unknown",
                "tray_state": "attention",
                "network_lock": "network_unlock_failed",
                "step": 7,
            },
            {"status": "NoManagedPolicy", "tray_state": "disconnected", "step": 8},
            {
                "status": "TunnelStarting",
                "connectivity": "online",
                "tray_state": "connected",
                "step": 9,
            },
            {"status": "NoManagedPolicy", "closed": True, "step": 10},
        ]
        tray.check_active_trace(events, 10)
        for broken in (
            # Снятый статус локального прокси больше не считается подключением.
            {"status": "Connected", "tray_state": "connected"},
            {"status": "TunnelStarting", "tray_state": "unknown"},
            {"status": "Unknown", "tray_state": "connected"},
            # Туннель без итога проверки связности — ещё не «Подключено».
            {"status": "TunnelStarting", "tray_state": "connected"},
            {
                "status": "TunnelStarting",
                "connectivity": "checking",
                "tray_state": "connected",
            },
            # Неудачная проверка не рисуется подтверждённым доступом.
            {
                "status": "TunnelStarting",
                "connectivity": "offline",
                "tray_state": "connected",
            },
            # «Отключить» оставил блокировку kill switch без карточки.
            {"status": "VerifiedRules", "tray_state": "attention"},
        ):
            with self.subTest(broken=broken), self.assertRaises(RuntimeError):
                tray.check_active_trace([broken, *events], 10)
        # Без «Отключено» после карточки блокировка не снята.
        with self.assertRaises(RuntimeError):
            tray.check_active_trace([*events[:5], *events[6:]], 10)
        # Без сбоя Unlock сценарий не проверил «Отключить» трея без сессии.
        with self.assertRaises(RuntimeError):
            tray.check_active_trace([*events[:3], *events[5:]], 10)
        # Без «Подключено» сценарий не проверил сессию.
        with self.assertRaises(RuntimeError):
            tray.check_active_trace(
                [event for event in events if event.get("tray_state") != "connected"],
                10,
            )
        with self.assertRaises(RuntimeError):
            tray.check_active_trace(events, 11)

    def test_offline_trace_shows_attention_without_connected(self) -> None:
        offline = {
            "status": "TunnelStarting",
            "connectivity": "offline",
            "tray_state": "attention",
        }
        events = [
            {"status": "TunnelStarting", "tray_state": "pending", "step": 4},
            {**offline, "step": 5},
            {"status": "Stopping", "tray_state": "pending", "step": 7},
            {
                "status": "Unknown",
                "tray_state": "attention",
                "network_lock": "network_unlock_failed",
                "step": 7,
            },
            {"status": "NoManagedPolicy", "tray_state": "disconnected", "step": 8},
            {**offline, "step": 9},
            {"status": "NoManagedPolicy", "closed": True, "step": 10},
        ]
        tray.check_active_trace(events, 10, online=False)
        # Ожидался успех проверки, а сессия его не получила.
        with self.assertRaises(RuntimeError):
            tray.check_active_trace(events, 10)

    def test_helper_calls_are_stop_and_unlock_per_disconnect(self) -> None:
        calls = [
            "State",
            "Capabilities",
            "Prepare",
            "Apply",
            "State",
            "Stop",
            "Unlock",
            "State",
            "Unlock",
            "Prepare",
            "Apply",
            "Stop",
            "Unlock",
        ]
        tray.check_helper_calls(calls)
        for broken in (
            # Прежнее поведение: «Отключить» оставлял блокировку до ручного Unlock.
            [m for m in calls if m != "Unlock"] + ["Unlock"],
            calls[:-1],
            [*calls[:6], *calls[7:]],
        ):
            with self.subTest(broken=broken), self.assertRaises(RuntimeError):
                tray.check_helper_calls(broken)


class NoTrayScenarioTests(unittest.TestCase):
    def test_close_without_tray_is_quit(self) -> None:
        # Без трея закрытие окна — «Выйти и отключиться» (ADR-018, T20):
        # сценарий не нажимает выход отдельно.
        steps = tray.no_tray_steps()
        self.assertEqual([step["ui"]["action"] for step in steps["close"]], ["close"])
        quit_steps = steps["settings-quit"]
        self.assertEqual(quit_steps[-1]["ui"]["object"], "settingsQuitButton")
        self.assertFalse(
            any(
                step["ui"]["action"] == "quit"
                for scenario in steps.values()
                for step in scenario
            ),
            "выход без трея не использует пункт меню трея",
        )

    def test_trace_requires_exit_without_hidden_window(self) -> None:
        events = [
            {"tray_available": False, "window_visible": True, "closed": False},
            {"tray_available": False, "window_visible": True, "closed": True},
        ]
        tray.check_no_tray_trace(events)
        for broken in (
            # Прежнее поведение: закрытие игнорировалось, приложение не вышло.
            events[:1],
            # Окно спрятано без трея: вернуть его нечем.
            [{**events[0], "window_visible": False}, events[1]],
            # Трей был доступен: сценарий проверил не то.
            [{**events[0], "tray_available": True}, events[1]],
        ):
            with self.subTest(broken=broken), self.assertRaises(RuntimeError):
                tray.check_no_tray_trace(broken)


class ProcessLifetimeTests(unittest.TestCase):
    def test_exited_leader_remains_reserved_until_group_cleanup(self) -> None:
        import os
        import subprocess

        process = subprocess.Popen(
            [sys.executable, "-c", "pass"], start_new_session=True
        )
        try:
            self.assertEqual(tray.wait_exit(process, 3), 0)
            self.assertIsNone(process.returncode)
            self.assertTrue(Path(f"/proc/{process.pid}").exists())
        finally:
            tray.stop_group(process)
        self.assertEqual(process.returncode, 0)
        with self.assertRaises(ProcessLookupError):
            os.killpg(process.pid, 0)

    def test_cleanup_kills_held_listener_after_leader_exits(self) -> None:
        import socket
        import subprocess
        import time

        with tempfile.TemporaryDirectory() as directory:
            address = Path(directory) / "port"
            child = (
                "import signal,socket,time,pathlib; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(); "
                f"pathlib.Path({str(address)!r}).write_text(str(s.getsockname()[1])); "
                "time.sleep(30)"
            )
            leader = (
                "import subprocess,sys; "
                f"subprocess.Popen([sys.executable,'-c',{child!r}])"
            )
            process = subprocess.Popen(
                [sys.executable, "-c", leader], start_new_session=True
            )
            try:
                tray.wait_exit(process, 3)
                deadline = time.monotonic() + 3
                while not address.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                port = int(address.read_text())
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    pass
            finally:
                tray.stop_group(process)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) != 0:
                        break
                time.sleep(0.02)
            else:
                self.fail("Дочерний listener пережил cleanup группы")
