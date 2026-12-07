"""Изолированные Qt tray regression: fallback и активная системная сессия."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

from desktop_smoke import Fixture, step
from desktop_ui_smoke import execute, ui

# Fake helper `Network1` из COMPONENT-смока системной сессии.
SYSTEM_SMOKE = (
    Path(__file__).resolve().parents[1] / "crates/yonik-desktop/tests/system_smoke.py"
)
# Сценарий fake helper из system_smoke.py: первый Unlock не удаётся.
TRAY_SCENARIO = "tray-unlock-retry"
# Статус трея активной сессии по итогу проверки связности (ADR-021):
# «Подключено» или «Подключено, но сайты не открываются».
SESSION_TRAY = {True: "connected", False: "attention"}
SESSION_DISPLAY = {True: "connected", False: "no_internet"}


def wait_exit(process: subprocess.Popen, timeout: float) -> int:
    """Дождаться выхода без reap: PID лидера защищает идентификатор группы."""
    deadline = time.monotonic() + timeout
    while True:
        result = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if result is not None:
            return (
                result.si_status
                if result.si_code == os.CLD_EXITED
                else -result.si_status
            )
        if time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired(process.args, timeout)
        time.sleep(0.02)


def stop_group(process: subprocess.Popen) -> None:
    """Завершить всю собственную группу до освобождения PID её лидера."""
    os.killpg(process.pid, signal.SIGTERM)
    try:
        wait_exit(process, 3)
    except subprocess.TimeoutExpired:
        pass
    finally:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)


def no_tray_steps() -> dict[str, list[dict[str, object]]]:
    """Выход без трея (GNOME без AppIndicator): закрытие окна и кнопка настроек.

    Без трея скрытое окно не вернуть, поэтому закрытие окна — «Выйти и
    отключиться» (ADR-018); та же команда есть в настройках.
    """
    ready = {"ready": True, "closed": False}
    return {
        "close": [
            {
                "when": ready,
                "ui_when": {"window": {"visible": True}},
                "ui": {"action": "close"},
                "capture_name": "before-close.png",
            },
        ],
        "settings-quit": [
            ui("click", "settingsButton", when=ready),
            ui(
                "click",
                "settingsQuitButton",
                expect={"window": {"page": 2}},
                capture="settings-quit.png",
            ),
        ],
    }


def check_no_tray_trace(events: list[dict]) -> None:
    """Без трея выход завершает приложение, не пряча окно до закрытия."""
    if not events or not events[-1].get("closed"):
        raise RuntimeError("Выход без трея не завершил приложение")
    if any(event.get("tray_available") is not False for event in events):
        raise RuntimeError("Gate требует Qt без доступного трея")
    if any(
        event.get("window_visible") is False and not event.get("closed")
        for event in events
    ):
        raise RuntimeError("Без трея окно скрыто: вернуть его нечем")


def run(binary: Path, output: Path) -> None:
    """Проверить настоящий close и выход из окна без трея в отдельной session bus."""
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="yonik-tray-") as temporary:
        root = Path(temporary)
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        os.environ["XDG_RUNTIME_DIR"] = str(runtime)
        result: dict[str, object] = {}
        for name, steps in no_tray_steps().items():
            scenario = output / name
            scenario.mkdir()
            data = root / name
            data.mkdir()
            events = execute(binary, data, steps, scenario, "1")
            check_no_tray_trace(events)
            result[name] = {"steps": len(steps), "events": len(events), "closed": True}
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")


@contextmanager
def fake_helper(log: Path) -> Iterator[str]:
    """Частная системная шина с fake helper (сценарий tray-unlock-retry).

    Stop оставляет блокировку `verified_rules`; первый Unlock не удаётся,
    следующие снимают её.
    """
    daemon = subprocess.Popen(
        ["dbus-daemon", "--session", "--nofork", "--print-address=1"],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert daemon.stdout is not None
        address = daemon.stdout.readline().strip()
        service = subprocess.Popen(
            [
                sys.executable,
                str(SYSTEM_SMOKE),
                "--fixture",
                address,
                TRAY_SCENARIO,
                str(log),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            assert service.stdout is not None
            if service.stdout.readline().strip() != "ready":
                raise RuntimeError("Не запущен собственный fake helper")
            yield address
        finally:
            service.terminate()
            service.wait(timeout=5)
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)


def tray_steps(subscription: str, online: bool = True) -> list[dict[str, object]]:
    """Сценарий трея: подключение, скрытие, «Отключить» = Stop + Unlock, выход.

    Первый Unlock fake helper не удаётся: трей показывает «Сеть заблокирована»,
    а его «Отключить» без сессии снимает блокировку (ADR-018). Сессия ждёт
    итога проверки связности (`--smoke-connectivity`, ADR-021).
    """
    connected = {
        "can_stop": True,
        "status": "TunnelStarting",
        "display_status": SESSION_DISPLAY[online],
    }
    return [
        step(
            {"ready": True},
            "add_source",
            name="Локальный",
            url=subscription,
            local_exception=True,
            route="direct",
        ),
        step({"sources_count": 1, "busy": False}, "refresh"),
        step({"profiles_count": 1, "busy": False}, "select_profile", id=1, revision=1),
        {
            "when": {"selected_profile": 1, "can_connect": True},
            "ui": {"action": "menuConnect"},
        },
        # Активная системная сессия после проверки связности: «Подключено» с
        # галочкой или предупреждение «сайты не открываются».
        {
            "when": {**connected, "tray_state": SESSION_TRAY[online]},
            "ui": {"action": "close"},
        },
        {
            "when": {"can_stop": True, "tray_available": True},
            "ui_when": {"window": {"visible": True}},
            "ui": {"action": "close"},
        },
        # «Отключить»: backend сам отправляет Stop, затем Unlock.
        {
            "when": {"can_stop": True},
            "ui_when": {"window": {"visible": True}},
            "ui": {"action": "menuDisconnect"},
        },
        # Unlock не удался: «Сеть заблокирована», окно показано, «Отключить»
        # в трее доступно и без сессии.
        {
            "when": {
                "network_lock": "network_unlock_failed",
                "can_stop": False,
                "system_busy": False,
                "tray_state": "attention",
            },
            "ui_when": {"window": {"visible": True}},
            "ui": {"action": "menuDisconnect"},
        },
        {
            "when": {
                "system_state": "NoManagedPolicy",
                "system_busy": False,
                "can_connect": True,
                "network_lock": None,
                "tray_state": "disconnected",
            },
            "ui": {"action": "menuConnect"},
        },
        {
            "when": {**connected, "tray_state": SESSION_TRAY[online]},
            "ui": {"action": "quit"},
        },
    ]


# Значение счётчика step в trace сразу после close активной сессии.
HIDDEN_STEP = 5


def active(binary: Path, output: Path, online: bool = True) -> None:
    """Настоящие Qt SNI, IPC relaunch и системная сессия с fake helper.

    Проверка связности не обращается к внешней сети: её итог задаёт
    `--smoke-connectivity` (ADR-021).
    """
    output.mkdir(parents=True, exist_ok=False)
    import dbus
    import dbus.service
    from dbus.mainloop.glib import DBusGMainLoop
    from gi.repository import GLib

    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus(private=True)
    bus.set_exit_on_disconnect(False)
    name = dbus.service.BusName("org.kde.StatusNotifierWatcher", bus)
    registered: list[str] = []

    class Watcher(dbus.service.Object):
        @dbus.service.method("org.kde.StatusNotifierWatcher", in_signature="s")
        def RegisterStatusNotifierItem(self, service: str) -> None:
            registered.append(str(service))

        @dbus.service.method(
            "org.freedesktop.DBus.Properties", in_signature="ss", out_signature="v"
        )
        def Get(self, interface: str, prop: str) -> object:
            return {
                "IsStatusNotifierHostRegistered": dbus.Boolean(True),
                "ProtocolVersion": dbus.Int32(0),
                "RegisteredStatusNotifierItems": dbus.Array(registered, signature="s"),
            }[prop]

    watcher = Watcher(bus, "/StatusNotifierWatcher")
    loop = GLib.MainLoop()
    thread = threading.Thread(target=loop.run, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="yt-") as temporary:
            root = Path(temporary)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            os.environ.update(
                XDG_RUNTIME_DIR=str(runtime),
                QT_QPA_PLATFORM="offscreen",
                QT_QPA_PLATFORMTHEME="kde",
                QT_QUICK_BACKEND="software",
            )
            handler = type(
                "LocalFixture",
                (Fixture,),
                {"body": b"trojan://synthetic@192.0.2.1:443#Synthetic"},
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            http = threading.Thread(target=server.serve_forever)
            http.start()
            steps = tray_steps(f"http://127.0.0.1:{server.server_port}/", online)
            script = root / "script.json"
            script.write_text(json.dumps({"steps": steps}, ensure_ascii=False))
            trace = output / "trace.jsonl"
            command = [
                str(binary),
                "--smoke-test",
                "--data-dir",
                str(root / "data"),
                "--engine-dir",
                str(root / "empty-engines"),
            ]
            try:
                with fake_helper(output / "rpc.jsonl") as address:
                    os.environ["DBUS_SYSTEM_BUS_ADDRESS"] = address
                    process = subprocess.Popen(
                        command
                        + [
                            "--smoke-script",
                            str(script),
                            "--smoke-trace",
                            str(trace),
                            "--smoke-connectivity",
                            "online" if online else "offline",
                        ],
                        stderr=(output / "stderr.log").open("wb"),
                        start_new_session=True,
                        stdin=subprocess.DEVNULL,
                    )
                    try:
                        deadline = time.monotonic() + 35
                        hidden = False
                        while time.monotonic() < deadline:
                            events = (
                                [
                                    json.loads(line)
                                    for line in trace.read_text().splitlines()
                                ]
                                if trace.exists()
                                else []
                            )
                            if any(
                                e.get("step") == HIDDEN_STEP
                                and e.get("window_visible") is False
                                and e.get("status") == "TunnelStarting"
                                and e.get("tray_state") == SESSION_TRAY[online]
                                for e in events
                            ):
                                hidden = True
                                # Исчезновение владельца и новый владелец на private bus.
                                registrations_before = len(registered)
                                owner_before = bus.get_unique_name()
                                bus.release_name("org.kde.StatusNotifierWatcher")
                                watcher.remove_from_connection()
                                del name
                                bus.close()
                                time.sleep(0.3)
                                bus = dbus.SessionBus(private=True)
                                bus.set_exit_on_disconnect(False)
                                name = dbus.service.BusName(
                                    "org.kde.StatusNotifierWatcher", bus
                                )
                                if bus.get_unique_name() == owner_before:
                                    raise RuntimeError(
                                        "Watcher не сменил D-Bus владельца"
                                    )
                                watcher = Watcher(bus, "/StatusNotifierWatcher")
                                registration_deadline = time.monotonic() + 3
                                while (
                                    len(registered) <= registrations_before
                                    and time.monotonic() < registration_deadline
                                ):
                                    time.sleep(0.05)
                                if len(registered) <= registrations_before:
                                    raise RuntimeError("Нет повторной регистрации SNI")
                                subprocess.run(
                                    command,
                                    check=True,
                                    timeout=5,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL,
                                )
                                break
                            time.sleep(0.05)
                        code = wait_exit(process, 8)
                        if not hidden or len(registered) < 2 or code != 0:
                            raise RuntimeError(
                                f"Active tray: hidden={hidden}, registered={bool(registered)}, exit={code}"
                            )
                        events = [
                            json.loads(line) for line in trace.read_text().splitlines()
                        ]
                        check_active_trace(events, len(steps), online)
                        calls = [
                            json.loads(line)["method"]
                            for line in (output / "rpc.jsonl").read_text().splitlines()
                        ]
                        check_helper_calls(calls)
                        (output / "result.json").write_text(
                            json.dumps(
                                {
                                    "hidden_session": True,
                                    "relaunch": True,
                                    "online": online,
                                    "watcher_restart": True,
                                    "menu_connect_disconnect": True,
                                    "tray_states": sorted(
                                        {
                                            event["tray_state"]
                                            for event in events
                                            if "tray_state" in event
                                        }
                                    ),
                                    "stop_quit": True,
                                    "registered": len(registered),
                                }
                            )
                        )
                    finally:
                        stop_group(process)
            finally:
                os.environ.pop("DBUS_SYSTEM_BUS_ADDRESS", None)
                server.shutdown()
                server.server_close()
                http.join(timeout=3)
    finally:
        try:
            watcher.remove_from_connection()
        finally:
            try:
                loop.quit()
            finally:
                thread.join(timeout=3)
                del name
                if thread.is_alive():
                    raise RuntimeError("GLib thread не завершился за 3 секунды")


def session_checked(event: dict, online: bool) -> bool:
    """Туннель работает, и проверка связности дала ожидаемый итог."""
    return event.get("status") == "TunnelStarting" and event.get("connectivity") == (
        "online" if online else "offline"
    )


def check_active_trace(events: list[dict], steps: int, online: bool = True) -> None:
    """Трей следует статусу сессии, проверке связности (ADR-021) и ADR-018.

    «Подключено» — только при TunnelStarting с успешной проверкой связности;
    до итога проверки — «Проверка соединения…» (pending). «Внимание» — только
    «сайты не открываются» после неудачной проверки или карточка «Сеть
    заблокирована» после неудачного Unlock: «Отключить» не оставляет
    блокировку kill switch (VerifiedRules без карточки), а после «Отключить»
    трея без сессии сеть снова «Отключено».
    """
    if not events or not events[-1].get("closed") or events[-1].get("step") != steps:
        raise RuntimeError("Quit не подтвердил завершение всех шагов")
    if any(
        (event.get("tray_state") == "connected") != session_checked(event, True)
        for event in events
    ):
        raise RuntimeError("Трей и статус системной сессии расходятся")
    if any(
        event.get("status") == "TunnelStarting"
        and event.get("connectivity") in (None, "checking")
        and event.get("tray_state") != "pending"
        for event in events
    ):
        raise RuntimeError("Туннель без итога проверки показан не проверкой")
    if any(
        event.get("tray_state") == "attention"
        and event.get("network_lock") != "network_unlock_failed"
        and not session_checked(event, False)
        for event in events
    ):
        raise RuntimeError("Блокировка без карточки: «Отключить» не снял её")
    attention = [
        index
        for index, event in enumerate(events)
        if event.get("tray_state") == "attention"
        and event.get("network_lock") == "network_unlock_failed"
    ]
    if not attention:
        raise RuntimeError("Trace не прошёл карточку блокировки после сбоя Unlock")
    if not any(
        event.get("tray_state") == "disconnected"
        for event in events[attention[-1] + 1 :]
    ):
        raise RuntimeError("«Отключить» трея не снял блокировку")
    if not any(session_checked(event, online) for event in events):
        raise RuntimeError("Trace не прошёл подключение с итогом проверки связности")


def check_helper_calls(calls: list[str]) -> None:
    """Каждое «Отключить» и выход — Stop и Unlock; без сессии — только Unlock."""
    effects = [method for method in calls if method in ("Apply", "Stop", "Unlock")]
    expected = ["Apply", "Stop", "Unlock", "Unlock", "Apply", "Stop", "Unlock"]
    if effects != expected:
        raise RuntimeError(f"Fake helper: {effects} вместо {expected}")


def main() -> int:
    """Запустить проверку, не подключаясь к пользовательской D-Bus."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--active",
        action="store_true",
        help="SNI-трей и системная сессия с fake helper на частной шине",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="с --active: проверка связности не проходит (ADR-021)",
    )
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.isolated:
        return subprocess.run(
            [
                "dbus-run-session",
                "--",
                "python",
                str(Path(__file__).resolve()),
                str(args.binary.resolve()),
                "--output",
                str(args.output.resolve()),
                "--isolated",
                *(["--active"] if args.active else []),
                *(["--offline"] if args.offline else []),
            ],
            check=False,
        ).returncode
    if args.offline and not args.active:
        parser.error("--offline требует --active")
    if args.active:
        active(
            args.binary.resolve(strict=True), args.output.resolve(), not args.offline
        )
    else:
        run(args.binary.resolve(strict=True), args.output.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
