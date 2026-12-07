"""Проверка закреплёнными ядрами конфигов системного TUN с DNS через туннель.

`yonik-compile --tunnel-dns` генерирует конфиги Xray и sing-box для нескольких
политик; sing-box проверяет их через `check`, Xray через `run -test`. Xray
разбирает JSON без запрета неизвестных полей, поэтому ключи секции `dns` и
outbound `dns-out` дополнительно сверяются с json-тегами исходника Xray: поле,
переименованное в новой версии, иначе молча игнорировалось бы.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

LOG = logging.getLogger("yonik.tunnel-dns-configs")
COMMAND_TIMEOUT = 60
URI = "vless://00112233-4455-6677-8899-aabbccddeeff@proxy.example:443?security=tls"
TUN_ARGUMENTS = (
    "--tun-id",
    "1",
    "--tun-mtu",
    "1500",
    "--routing-mark",
    "99",
    "--tun-address",
    "198.18.0.1/30",
    "--tun-address",
    "2001:db8:746f::1/126",
    "--tunnel-dns",
    "--emit-secret-config",
)
PROBE_PORT = "10809"
# Политики из плана T05: без правил, LAN и пользовательский Direct,
# пресетные Direct/Block (IP-часть RU Direct). Для TUN CLI принимает только
# IP-политику.
POLICIES: dict[str, dict[str, Any] | None] = {
    "без правил": None,
    "LAN, Direct и Block": {
        "version": 1,
        "default_action": "proxy",
        "lan": ["10.0.0.0/8"],
        "user_rules": [
            {
                "id": 1,
                "action": "direct",
                "conditions": {"ip_cidr": ["192.168.0.0/16"]},
            }
        ],
        "preset_rules": [
            {"id": 2, "action": "direct", "conditions": {"ip_cidr": ["5.3.0.0/16"]}},
            {
                "id": 3,
                "action": "block",
                "conditions": {"ip_cidr": ["203.0.113.0/24"]},
            },
        ],
    },
}
XRAY_DNS_OUTBOUND_TAG = "dns-out"
XRAY_CONFIG_SOURCE = Path("infra/conf")


class CheckError(RuntimeError):
    pass


def run(command: list[str], stdin: str | None = None) -> str:
    result = subprocess.run(
        command,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=COMMAND_TIMEOUT,
        check=False,
    )
    if result.returncode:
        raise CheckError(
            f"{Path(command[0]).name} завершился с кодом {result.returncode}: "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )
    return result.stdout


def compile_config(
    compiler: Path, engine: str, policy: dict[str, Any] | None, work: Path
) -> dict[str, Any]:
    arguments = [str(compiler), engine, *TUN_ARGUMENTS]
    if policy is not None:
        policy_path = work / "policy.json"
        policy_path.write_text(json.dumps(policy))
        arguments += ["--policy", str(policy_path), "--policy-mode", "ip-only"]
        arguments += ["--probe-port", PROBE_PORT]
    config = json.loads(run(arguments, f"{URI}\n"))
    if not isinstance(config.get("dns"), dict):
        raise CheckError(f"{engine}: в конфиге нет секции dns")
    return config


def write_config(config: dict[str, Any], path: Path) -> Path:
    # В конфиге учётные данные probe: файл доступен только владельцу.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as file:
        json.dump(config, file)
    return path


def keys(value: Any) -> Iterator[str]:
    """Все ключи объектов JSON на любой глубине."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from keys(item)


def xray_dns_keys(config: dict[str, Any]) -> set[str]:
    """Ключи, которые добавляет перехват DNS: секция dns и outbound dns-out."""
    outbounds = [
        item
        for item in config.get("outbounds", [])
        if item.get("tag") == XRAY_DNS_OUTBOUND_TAG
    ]
    if len(outbounds) != 1:
        raise CheckError("Xray: ожидался один outbound dns-out")
    return set(keys(config["dns"])) | set(keys(outbounds[0]))


def xray_json_tags(source: Path) -> set[str]:
    tags: set[str] = set()
    pattern = re.compile(r'json:"([^",]+)')
    for path in (source / XRAY_CONFIG_SOURCE).rglob("*.go"):
        if not path.name.endswith("_test.go"):
            tags.update(pattern.findall(path.read_text(errors="replace")))
    if not tags:
        raise CheckError("В исходнике Xray не найдены json-теги infra/conf")
    return tags


def check(
    compiler: Path, sing_box: Path, xray: Path, xray_source: Path, work: Path
) -> None:
    tags = xray_json_tags(xray_source)
    for index, (name, policy) in enumerate(POLICIES.items()):
        case = work / f"case-{index}"
        case.mkdir()
        sing_box_config = write_config(
            compile_config(compiler, "sing-box", policy, case), case / "sing-box.json"
        )
        run([str(sing_box), "check", "-c", str(sing_box_config)])
        xray_value = compile_config(compiler, "xray", policy, case)
        unknown = sorted(xray_dns_keys(xray_value) - tags)
        if unknown:
            raise CheckError(f"Xray не знает полей DNS-перехвата: {', '.join(unknown)}")
        xray_config = write_config(xray_value, case / "xray.json")
        run([str(xray), "run", "-test", "-c", str(xray_config)])
        LOG.info("Политика «%s»: sing-box и Xray приняли конфиги", name)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--sing-box", type=Path, required=True)
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--xray-source", type=Path, required=True)
    options = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        with tempfile.TemporaryDirectory(prefix="yonik-tunnel-dns-") as directory:
            check(
                options.compiler,
                options.sing_box,
                options.xray,
                options.xray_source,
                Path(directory),
            )
    except (CheckError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        LOG.error("Проверка DNS через туннель не прошла: %s", error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
