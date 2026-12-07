"""Два запуска настоящего Qt с отдельными синтетическими настройками."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from desktop_ui_smoke import execute, ui  # noqa: E402

# Поля снятых настроек версии 3 (ядро, HTTPS-проверка, DNS обновлений через
# прокси, Fake DNS, расписание подписок): файл с ними загружается без
# предупреждения, а первая запись другой настройки сохраняет версию 4 без них
# (ADR-016).
LEGACY = {
    "engine": "sing-box",
    "probe_url": "https://example.com/check",
    "probe_status": 200,
    "proxy_fetch_dns": "127.0.0.1:5353",
    "system_fake_dns": ["example.test"],
    "system_fake_dns_policy_resolver": "[2001:db8::53]:5353",
    "subscription_interval_seconds": 172800,
    "subscription_background": False,
}


def main() -> None:
    binary = Path(sys.argv[1]).resolve(strict=True)
    output = Path(sys.argv[2]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="yonik-preferences-qt-") as temporary:
        root = Path(temporary)
        first = output / "first"
        second = output / "second"
        first.mkdir(exist_ok=True)
        second.mkdir(exist_ok=True)
        (root / "data").mkdir(mode=0o700)
        settings_path = root / "data" / "preferences.json"
        settings_path.write_text(
            json.dumps({"version": 3, "language": "ru", **LEGACY}) + "\n"
        )
        settings_path.chmod(0o600)
        # Ядро в снимке всегда Xray: сохранённое значение на подключение не влияет.
        loaded = {"ready": True, "preferences_warning": False, "engine": "xray"}
        execute(
            binary,
            root,
            [
                ui("click", "settingsButton", when=loaded),
                ui("click", "settingsAppearanceButton"),
                ui("key", "languageChoice", key="Down"),
                ui("key", "languageChoice", key="Enter"),
                ui(
                    "key",
                    "homeButton",
                    key="Tab",
                    when={"language": "en"},
                    expect={"window": {"language": "en"}},
                ),
                {"when": {}, "command": {"command": "shutdown"}},
            ],
            first,
            "1",
        )
        settings = json.loads(settings_path.read_text())
        assert settings["language"] == "en"
        assert settings["version"] == 4
        for key in LEGACY:
            assert key not in settings, key
        # Smoke создаёт новый ephemeral key на процесс: второй запуск получает
        # только preferences, без БД с ключом первого процесса.
        reopened = root / "reopened"
        (reopened / "data").mkdir(parents=True, mode=0o700)
        shutil.copy2(settings_path, reopened / "data" / "preferences.json")
        execute(
            binary,
            reopened,
            [
                ui(
                    "click",
                    "settingsButton",
                    when={**loaded, "language": "en"},
                    expect={"window": {"language": "en"}},
                ),
                {"when": {}, "command": {"command": "shutdown"}},
            ],
            second,
            "1",
        )
        (output / "result.json").write_text(
            json.dumps(
                {"launches": 2, "restored": ["language"], "legacy": sorted(LEGACY)}
            )
            + "\n"
        )


def runtime_write_failure(binary: Path, output: Path, conflict: str) -> None:
    """Ошибка после ready проверяется через видимый текст настоящего QML."""
    import subprocess
    import threading
    import time
    from unittest.mock import patch

    with tempfile.TemporaryDirectory(prefix="yonik-preferences-fault-") as temporary:
        root = Path(temporary)
        (root / "data").mkdir(mode=0o700)
        settings_path = root / "data" / "preferences.json"
        settings_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "engine": "xray",
                    "port": None,
                    "probe_url": "https://www.gstatic.com/generate_204",
                    "probe_status": 204,
                    "language": "ru",
                }
            )
        )
        settings_path.chmod(0o600)
        output.mkdir(parents=True, exist_ok=True)
        injected = threading.Event()
        faults: list[Exception] = []
        threads: list[threading.Thread] = []
        original_popen = subprocess.Popen

        def launch(*args: object, **kwargs: object) -> subprocess.Popen:
            process = original_popen(*args, **kwargs)

            def inject() -> None:
                deadline = time.monotonic() + 10
                try:
                    while time.monotonic() < deadline:
                        trace = output / "trace.jsonl"
                        if trace.exists() and '"ready":true' in trace.read_text():
                            name = (
                                f"preferences.tmp-{process.pid}"
                                if conflict == "temp"
                                else "preferences.json"
                            )
                            (root / "data" / name).write_bytes(b"foreign-preserve")
                            injected.set()
                            return
                        time.sleep(0.01)
                    raise RuntimeError("Нет ready для инъекции ошибки")
                except Exception as error:
                    faults.append(error)

            thread = threading.Thread(target=inject)
            threads.append(thread)
            thread.start()
            return process

        with patch("desktop_ui_smoke.subprocess.Popen", launch):
            execute(
                binary,
                root,
                [
                    ui("click", "settingsButton", when={"ready": True}),
                    ui("click", "settingsAppearanceButton"),
                    ui("key", "languageChoice", key="Down"),
                    ui("key", "languageChoice", key="Enter"),
                    ui(
                        "click",
                        "appearanceSaveError",
                        capture="runtime-write-error.png",
                        when={"error": "preferences_write"},
                        expect={
                            "window": {"language": "ru"},
                            "languageChoice": {"currentIndex": 0},
                            "appearanceSaveError": {
                                "visible": True,
                                "text": {"contains": "Не удалось сохранить"},
                            },
                        },
                    ),
                    {"when": {}, "command": {"command": "shutdown"}},
                ],
                output,
                "1",
            )
        for thread in threads:
            thread.join(timeout=12)
            assert not thread.is_alive()
        assert injected.is_set() and not faults, faults
        names = list((root / "data").glob("preferences.*"))
        assert any(path.read_bytes() == b"foreign-preserve" for path in names)
        (output / "result.json").write_text(
            json.dumps({"conflict": conflict, "visible_error": True, "language": "ru"})
            + "\n"
        )


if __name__ == "__main__":
    main()
    for conflict in ("temp", "changed"):
        runtime_write_failure(
            Path(sys.argv[1]).resolve(),
            Path(sys.argv[2]).resolve() / conflict,
            conflict,
        )
