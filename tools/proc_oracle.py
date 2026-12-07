"""Oracle процессов private PID namespace: снимок и остаток после baseline.

Zombie и повторное использование PID различаются по starttime.
"""

from __future__ import annotations

import os
from pathlib import Path


def snapshot(only_pid: int | None = None) -> dict[str, dict[str, int | str | None]]:
    rows = {}
    for path in Path("/proc").iterdir():
        if (
            not path.name.isdigit()
            or int(path.name) == os.getpid()
            or (only_pid is not None and int(path.name) != only_pid)
        ):
            continue
        try:
            stat = (path / "stat").read_text().rsplit(") ", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        # Zombie сохраняет identity, хотя smaps_rollup уже недоступен.
        row: dict[str, int | str | None] = {
            "state": stat[0],
            "fd": None,
            "threads": None,
            "pss": None,
            "private_dirty": None,
        }
        rows[f"{path.name}:{stat[19]}"] = row
        try:
            row["fd"] = len(list((path / "fd").iterdir()))
            row["threads"] = len(list((path / "task").iterdir()))
            memory = dict(
                line.split(":", 1)
                for line in (path / "smaps_rollup").read_text().splitlines()
                if ":" in line
            )
            row["pss"] = int(memory.get("Pss", "0").split()[0]) * 1024
            row["private_dirty"] = (
                int(memory.get("Private_Dirty", "0").split()[0]) * 1024
            )
        except (FileNotFoundError, ProcessLookupError):
            # Недоступные метрики не означают отсутствие процесса.
            pass
    return rows


def remaining(rows: dict, baseline: dict) -> dict:
    return {key: value for key, value in rows.items() if key not in baseline}
