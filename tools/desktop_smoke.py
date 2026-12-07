"""Нативный GUI smoke: только вымышленные URI, свой HTTP fixture и PID namespace."""

from __future__ import annotations

import argparse
import json
import logging
import os
import socket
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch

from engine_smoke import run_sandbox

LOG = logging.getLogger("desktop-smoke")


# Ключи trayState() в application.cpp: без текста, только перечень.
TRAY_STATES = frozenset(
    {"connected", "attention", "error", "pending", "unknown", "disconnected"}
)
# Причины карточки «Сеть заблокирована» (`network_lock`, ADR-018): ключи каталога.
NETWORK_LOCKS = frozenset(
    {"network_locked", "network_lock_connection_lost", "network_unlock_failed"}
)
# Итог проверки связности туннеля (`connectivity`, ADR-021).
CONNECTIVITY = frozenset({"checking", "online", "offline"})
# Общий статус окна и трея (`display_status`, ADR-021): ключи без текста.
DISPLAY_STATUSES = frozenset(
    {
        "initializing",
        "network_blocked",
        "checking",
        "connected",
        "no_internet",
        "rules_verified",
        "recovery_required",
        "preparing",
        "stopping",
        "unknown",
        "error",
        "disconnected",
        "unavailable",
    }
)


def validate_trace_metadata(events: list[dict[str, Any]]) -> None:
    """Отклоняет поля вне безопасной схемы smoke trace."""
    allowed = {
        "status",
        "ready",
        "busy",
        "error",
        "revision",
        "selected_profile",
        "closed",
        "source_count",
        "profile_count",
        "pending",
        "tcp_busy",
        "tcp_status",
        "tcp_samples_count",
        "tcp_samples_requested",
        "step",
        "can_stop",
        "probe_present",
        "window_visible",
        "tray_available",
        "tray_state",
        "network_lock",
        "system_busy",
        "connectivity",
        "display_status",
    }
    if any(set(event) - allowed for event in events):
        raise RuntimeError("Trace содержит поля вне разрешённых metadata")
    for event in events:
        for key in ("window_visible", "tray_available", "system_busy"):
            if key in event and type(event[key]) is not bool:
                raise RuntimeError("Lifecycle metadata должны быть булевыми")
        lock = event.get("network_lock")
        if lock is not None and (
            not isinstance(lock, str) or lock not in NETWORK_LOCKS
        ):
            raise RuntimeError("network_lock вне перечня причин блокировки")
        connectivity = event.get("connectivity")
        if connectivity is not None and (
            not isinstance(connectivity, str) or connectivity not in CONNECTIVITY
        ):
            raise RuntimeError("connectivity вне перечня итогов проверки")
        status = event.get("display_status", "disconnected")
        if not isinstance(status, str) or status not in DISPLAY_STATUSES:
            raise RuntimeError("display_status вне перечня статусов")
        state = event.get("tray_state", "disconnected")
        if not isinstance(state, str) or state not in TRAY_STATES:
            raise RuntimeError("tray_state вне перечня состояний трея")


class Fixture(BaseHTTPRequestHandler):
    body: bytes = b""

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, _format: str, *args: object) -> None:
        # Данные запроса не входят в диагностический вывод.
        return


def no_system_bus(root: Path) -> str:
    """Адрес системной шины без сокета: Connect детерминированно не находит helper."""
    return f"unix:path={root / 'no-system-bus'}"


def free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def step(
    when: dict[str, object], command: str, **arguments: object
) -> dict[str, object]:
    if command in ("connect", "stop") and not arguments:
        return {
            "when": when,
            "ui_when": {
                "window": {"page": 0},
                "mainConnectButton": {"enabled": True},
            },
            "ui": {"action": "click", "object": "mainConnectButton"},
        }
    return {"when": when, "command": {"command": command, **arguments}}


TRACE_LIMIT = 500_000


def read_trace(path: Path) -> list[dict[str, Any]]:
    """Читаем только ограниченный metadata trace, включая ещё не завершённый файл."""
    try:
        with path.open("rb") as stream:
            payload = stream.read(TRACE_LIMIT + 1)
    except FileNotFoundError:
        return []
    if len(payload) > TRACE_LIMIT:
        raise RuntimeError("Trace превысил лимит")
    return [json.loads(line) for line in payload.split(b"\n")[:-1] if line]


def run_case(
    binary: Path,
    engines: Path | None,
    output: Path,
    name: str,
    partial: bool,
    namespace: bool,
    *,
    profile: str | None = None,
    tcp_status: str | None = None,
) -> dict[str, object]:
    endpoint = free_port()
    bodies = [
        f"trojan://invented-secret@127.0.0.1:{endpoint}#Москва • TLS",
        "socks5://invented:password@192.0.2.1:1080#<b>Plain text</b>",
    ]
    if profile is not None:
        bodies = [profile]
    if partial:
        bodies.append("unknown://not-supported")
    handler = type(
        "SubscriptionFixture",
        (Fixture,),
        {"body": "\n".join(bodies).encode()},
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    trace = output / f"{name}.jsonl"
    screenshot = output / f"{name}.png"
    try:
        with tempfile.TemporaryDirectory(prefix=f"yonik-gui-{name}-") as temporary:
            root = Path(temporary)
            steps: list[dict[str, Any]] = [
                step(
                    {"ready": True, "sources_count": 0},
                    "add_source",
                    name="Тестовая подписка",
                    url=f"http://127.0.0.1:{server.server_port}/subscription",
                    local_exception=True,
                    route="direct",
                ),
                step({"sources_count": 1, "busy": False}, "refresh"),
            ]
            select = step(
                {
                    "profiles_count": len(bodies) - int(partial),
                    "busy": False,
                    "pending": False,
                },
                "select_profile",
                id=1,
                revision=1,
            )
            if partial:
                # Частичный отчёт сохраняется без окна подтверждения, итог виден в строке статуса.
                select["ui_when"] = {
                    "subscriptionFeedback": {
                        "text": {
                            "contains": f"Добавлено {len(bodies) - 1}, пропущено 1"
                        }
                    }
                }
                select["capture"] = True
            steps.append(select)
            if tcp_status is not None:
                steps.append(step({"selected_profile": 1}, "check_tcp"))
                finish_when = {"tcp_status": tcp_status, "tcp_busy": False}
                if tcp_status == "reachable":
                    finish_when.update(tcp_samples_count=3, tcp_samples_requested=3)
                finish = step(finish_when, "shutdown")
                finish["capture"] = True
                steps.append(finish)
            else:
                steps.append(
                    step({"selected_profile": 1}, "favorite", id=1, value=True)
                )
                finish = step({"selected_profile": 1, "busy": False}, "shutdown")
                finish["capture"] = not partial
                steps.append(finish)
            script = root / "script.json"
            script.write_text(json.dumps({"steps": steps}, ensure_ascii=False))
            command = (
                [
                    "unshare",
                    "--user",
                    "--map-current-user",
                    "--pid",
                    "--fork",
                    "--kill-child",
                    "--mount",
                    "--mount-proc",
                ]
                if namespace
                else []
            ) + [
                str(binary),
                "--smoke-test",
                "--data-dir",
                str(root / "data"),
                "--smoke-script",
                str(script),
                "--smoke-trace",
                str(trace),
                "--smoke-screenshot",
                str(screenshot),
            ]
            if engines is not None:
                command.extend(["--engine-dir", str(engines)])
            # Несуществующая системная шина: GUI не достигает установленного
            # на хосте helper и не меняет сеть машины.
            with patch.dict(
                os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": no_system_bus(root)}
            ):
                run_sandbox(command, timeout=45)
        events = read_trace(trace)
        if not events or not events[-1].get("closed"):
            raise RuntimeError("Нет подтверждения closed после cleanup")
        if not screenshot.is_file() or screenshot.stat().st_size < 1000:
            raise RuntimeError("Окно не сохранило собственный screenshot")
        text = trace.read_text()
        if "invented-secret" in text or "subscription" in text or "password" in text:
            raise RuntimeError("Чувствительные данные попали в trace")
        validate_trace_metadata(events)
        if tcp_status is not None and not any(
            event.get("tcp_status") == tcp_status for event in events
        ):
            raise RuntimeError("Ожидаемый TCP результат не получен")
        if tcp_status == "reachable" and not any(
            event.get("tcp_status") == "reachable"
            and event.get("tcp_samples_count") == 3
            and event.get("tcp_samples_requested") == 3
            for event in events
        ):
            raise RuntimeError("GUI не подтвердил три TCP-выборки")
        return {
            "case": name,
            "events": len(events),
            "closed": True,
            "screenshot": str(screenshot),
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def run_tcp(
    binary: Path, output: Path, *, native_dns: bool = True, namespace: bool = True
) -> list[dict[str, object]]:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.listen(2)
    listener.settimeout(15)
    failures: list[str] = []
    closed: list[bool] = []
    cases = [("tcp-literal", "127.0.0.1", namespace, "reachable")]
    if native_dns:
        if namespace:
            cases.append(
                ("tcp-resolver-restricted", "localhost", True, "resolver_unavailable")
            )
        # Host root/service UID не отображены в user namespace. Проверяем native
        # resolver в исходном UID-пространстве; сценарий не запускает ядра.
        cases.append(("tcp-resolved", "localhost", False, "reachable"))
    expected_connections = 3 * sum(status == "reachable" for _, _, _, status in cases)

    def accept_probes() -> None:
        try:
            for _ in range(expected_connections):
                with listener.accept()[0] as client:
                    client.settimeout(5)
                    if client.recv(1) != b"":
                        raise RuntimeError("TCP probe отправил payload")
                    closed.append(True)
        except (OSError, RuntimeError) as error:
            failures.append(type(error).__name__)
        finally:
            listener.close()

    thread = threading.Thread(target=accept_probes, daemon=True)
    thread.start()
    results = []
    try:
        for name, host, scoped, status in cases:
            results.append(
                run_case(
                    binary,
                    None,
                    output,
                    name,
                    False,
                    scoped,
                    profile=f"trojan://invented-secret@{host}:{port}#TCP fixture",
                    tcp_status=status,
                )
            )
        thread.join(timeout=15)
        if thread.is_alive() or failures or len(closed) != expected_connections:
            raise RuntimeError("TCP fixture не подтвердил EOF/cleanup")
        results.append(
            run_case(
                binary,
                None,
                output,
                "tcp-refused",
                False,
                namespace,
                profile=f"trojan://invented-secret@127.0.0.1:{port}#TCP closed fixture",
                tcp_status="connect_failed",
            )
        )
        return results
    finally:
        listener.close()
        thread.join(timeout=16)
        if thread.is_alive():
            raise RuntimeError("TCP fixture не завершился")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--engine-dir", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--no-namespace",
        action="store_true",
        help="Без PID/user namespace; только сценарии без native DNS",
    )
    parser.add_argument(
        "--case",
        choices=("profiles", "partial", "tcp", "tcp-basic", "all"),
        default="profiles",
    )
    arguments = parser.parse_args()
    if arguments.no_namespace and arguments.case not in (
        "profiles",
        "partial",
        "tcp-basic",
    ):
        parser.error("--no-namespace разрешён только для profiles/partial/tcp-basic")
    binary = arguments.binary.resolve(strict=True)
    engines = (
        arguments.engine_dir.resolve(strict=True) if arguments.engine_dir else None
    )
    output = arguments.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    cases = (
        ("profiles", "partial", "tcp") if arguments.case == "all" else (arguments.case,)
    )
    results = []
    for name in cases:
        if name in ("tcp", "tcp-basic"):
            results.extend(
                run_tcp(
                    binary,
                    output,
                    native_dns=name == "tcp",
                    namespace=not arguments.no_namespace,
                )
            )
            continue
        result = run_case(
            binary,
            engines,
            output,
            name,
            name == "partial",
            not arguments.no_namespace,
        )
        results.append(result)
        LOG.info("%s: closed подтверждён, screenshot сохранён", name)
    (output / "results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n"
    )
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    raise SystemExit(main())
