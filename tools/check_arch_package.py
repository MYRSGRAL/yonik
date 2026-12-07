#!/usr/bin/env python3
"""Проверить архив без распаковки и исполнения пакетных hooks (tar или .zst)."""

import argparse
import hashlib
import json
import re
import shlex
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

MAX_PKGINFO = 64 * 1024
RECIPE = "packaging/arch/PKGBUILD"
# Данные снимка исходников: bump ревизии меняет только их, исполняемый shell
# остаётся под seal. Каждое значение — одна строка с начала строки в строгом
# формате, без подстановок и пробелов; группа 1 — само значение.
SNAPSHOT_FIELDS = {
    b"pkgver": re.compile(rb"(0\.1\.0\.r[0-9]{8})"),
    b"pkgrel": re.compile(rb"([1-9][0-9]*)"),
    b"_revision": re.compile(rb"([0-9a-f]{40})"),
    b"sha256sums": re.compile(rb"\('([0-9a-f]{64})'\)"),
}
SNAPSHOT_PLACEHOLDER = b"@SNAPSHOT@"
# VCS-рецепт для тестировщиков: исходники из main без checksum. makepkg сам
# переписывает в нём pkgver и pkgrel после pkgver(), поэтому вне seal остаются
# только они; формат pkgver совпадает с выводом pkgver() рецепта.
GIT_RECIPE = "packaging/arch/yonik-git/PKGBUILD"
GIT_SNAPSHOT_FIELDS = {
    b"pkgver": re.compile(rb"(0\.1\.0\.r[0-9]{8}\.[1-9][0-9]*\.g[0-9a-f]{7,40})"),
    b"pkgrel": SNAPSHOT_FIELDS[b"pkgrel"],
}


def validate_pkginfo(content: bytes, root: Path) -> None:
    """Сверяет metadata с уже проверенным seal рецептом, не исполняя shell."""
    if len(content) > MAX_PKGINFO:
        raise ValueError("Превышен лимит .PKGINFO")
    recipe = root / RECIPE
    validate_recipe(recipe)
    fields = {}
    for line in recipe.read_text().splitlines():
        key, separator, value = line.partition("=")
        if separator and key in {"pkgname", "pkgver", "pkgrel", "arch", "depends"}:
            fields[key] = shlex.split(value.strip("()"))
    expected = {
        "pkgname": fields["pkgname"],
        "pkgver": [fields["pkgver"][0] + "-" + fields["pkgrel"][0]],
        "arch": fields["arch"],
        "depend": fields["depends"],
    }
    actual: dict[str, list[str]] = {}
    # libalpm разделяет записи только LF, не Unicode separators/VT/FF.
    for line in content.decode("utf-8").split("\n"):
        if not line.strip() or line.startswith("#"):
            continue
        key, separator, value = line.partition(" = ")
        if not separator or not key or not value or any(ord(c) < 32 for c in line):
            raise ValueError("Некорректная строка .PKGINFO")
        if key in expected:
            actual.setdefault(key, []).append(value)
    if any(
        sorted(actual.get(key, [])) != sorted(value) for key, value in expected.items()
    ):
        raise ValueError(".PKGINFO не соответствует рецепту")


DESKTOP = """[Desktop Entry]
Type=Application
Name=yonik
Comment=Управление прокси-подключениями
Exec=/usr/bin/yonik-desktop
Icon=cloud.highpriority.yonik
Terminal=false
Categories=Network;
""".encode()


def expected_files(root: Path) -> dict[str, tuple[int, bytes | None]]:
    files = {
        name: (0o755, None)
        for name in (
            "usr/bin/yonik-desktop",
            "usr/lib/yonik/yonik-helper",
            "usr/lib/yonik/yonik-worker",
        )
    }
    for source, destination in (
        ("systemd", "usr/lib/systemd/system"),
        ("sysusers", "usr/lib/sysusers.d"),
        ("polkit", "usr/share/polkit-1/actions"),
        ("dbus", "usr/share/dbus-1"),
    ):
        source_root = root / "packaging" / source
        paths = source_root.rglob("*") if source == "systemd" else source_root.iterdir()
        for path in paths:
            if source == "systemd" and path.is_dir():
                continue
            parent = destination
            if source == "dbus":
                parent += "/system.d" if path.suffix == ".conf" else "/system-services"
            files[f"{parent}/{path.relative_to(source_root).as_posix()}"] = (
                0o644,
                path.read_bytes(),
            )
    files["usr/share/icons/hicolor/scalable/apps/cloud.highpriority.yonik.svg"] = (
        0o644,
        (root / "crates/yonik-desktop/assets/yonik.svg").read_bytes(),
    )
    files["usr/share/applications/cloud.highpriority.yonik.desktop"] = (0o644, DESKTOP)
    from compile_notices import collect

    entries, texts = collect(root)
    prefix = "usr/share/licenses/yonik/"
    for digest, data in texts.items():
        files[prefix + digest] = (0o644, data)
    files[prefix + "index.json"] = (
        0o644,
        json.dumps(entries, ensure_ascii=False).encode("utf-8"),
    )
    for name, source in {
        "inventory.json": "packaging/licenses/linux-inventory.json",
        "go-sources.json": "packaging/licenses/composition/go-sources.json",
        "SCOPE.md": "packaging/licenses/composition/P25-SCOPE.md",
        "SOURCE-OBLIGATIONS.md": "packaging/licenses/SOURCE-OBLIGATIONS.md",
        "LICENSE": "LICENSE",
    }.items():
        files[prefix + name] = (0o644, (root / source).read_bytes())
    return files


def validate_archive(
    path: Path, root: Path, *, bound_files: dict[str, tuple[int, str]] | None = None
) -> None:
    expected = expected_files(root)
    bound_files = bound_files or {}
    if expected.keys() & bound_files.keys():
        raise ValueError("Binding не может заменить frozen metadata")
    expected.update({name: (mode, None) for name, (mode, _) in bound_files.items()})
    seen = set()
    # zstd декодирует архив makepkg без дополнительного Python-модуля.
    process = None
    if path.suffix == ".zst":
        process = subprocess.Popen(["zstd", "-dc", str(path)], stdout=subprocess.PIPE)
    try:
        with (
            tarfile.open(fileobj=process.stdout, mode="r|")
            if process
            else tarfile.open(path) as archive
        ):
            for entry in archive:
                name = entry.name.removeprefix("./").rstrip("/")
                if (
                    name in seen
                    or ".." in PurePosixPath(name).parts
                    or name.startswith("/")
                ):
                    raise ValueError(f"Недопустимый путь: {name}")
                seen.add(name)
                if len(seen) > len(expected) + 128 or entry.size > 512 * 1024 * 1024:
                    raise ValueError("Превышен лимит пакетного архива")
                if entry.uid != 0 or entry.gid != 0 or entry.mode & 0o7022:
                    raise ValueError(f"Небезопасные права: {name}")
                if entry.isdir():
                    if entry.mode != 0o755:
                        raise ValueError(f"Неверные права каталога: {name}")
                    if not any(key.startswith(name + "/") for key in expected):
                        raise ValueError(f"Лишний каталог: {name}")
                    continue
                if not entry.isfile():
                    raise ValueError(f"Ссылка/специальный файл: {name}")
                if name == ".PKGINFO":
                    if entry.size > MAX_PKGINFO or entry.mode != 0o644:
                        raise ValueError("Неверный размер/mode .PKGINFO")
                    stream = archive.extractfile(entry)
                    assert stream is not None
                    validate_pkginfo(stream.read(MAX_PKGINFO + 1), root)
                    continue
                if name in (".BUILDINFO", ".MTREE"):
                    continue
                if name not in expected:
                    raise ValueError(f"Лишний файл/hook: {name}")
                mode, content = expected[name]
                if entry.mode != mode:
                    raise ValueError(f"Неверный mode: {name}")
                stream = archive.extractfile(entry)
                assert stream is not None
                if name in bound_files:
                    if (
                        hashlib.file_digest(stream, "sha256").hexdigest()
                        != bound_files[name][1]
                    ):
                        raise ValueError(f"Подменён bound payload: {name}")
                elif mode == 0o755:
                    if stream.read(4) != b"\x7fELF":
                        raise ValueError(f"Ожидался ELF: {name}")
                elif content is not None and (
                    entry.size != len(content)
                    or stream.read(len(content) + 1) != content
                ):
                    raise ValueError(f"Подменены metadata: {name}")
        if ".PKGINFO" not in seen:
            raise ValueError("Отсутствует .PKGINFO")
        if not expected.keys() <= seen:
            raise ValueError(f"Отсутствуют файлы: {expected.keys() - seen}")
    finally:
        if process:
            process.stdout.close()
            if process.wait() != 0:
                raise ValueError("Ошибка декомпрессии")


def normalize_recipe(
    content: bytes, fields: dict[bytes, re.Pattern[bytes]] = SNAPSHOT_FIELDS
) -> tuple[bytes, dict[str, str]]:
    """Заменяет значения снимка плейсхолдером и возвращает их после проверки.

    Bash разделяет строки только LF, поэтому и здесь делим только по b"\n":
    CR, VT и Unicode separators остаются частью строки и не проходят regex.
    """
    lines = content.split(b"\n")
    values: dict[str, str] = {}
    for index, line in enumerate(lines):
        key, separator, value = line.partition(b"=")
        pattern = fields.get(key)
        if not separator or pattern is None:
            continue
        name = key.decode()
        if name in values:
            raise ValueError(f"Повторное присваивание {name} в рецепте")
        match = pattern.fullmatch(value)
        if match is None:
            raise ValueError(f"Недопустимый формат {name} в рецепте")
        values[name] = match.group(1).decode()
        lines[index] = key + b"=" + SNAPSHOT_PLACEHOLDER
    missing = {key.decode() for key in fields} - values.keys()
    if missing:
        raise ValueError(f"В рецепте нет {', '.join(sorted(missing))}")
    return b"\n".join(lines), values


def recipe_values(path: Path) -> dict[str, str]:
    """Значения снимка из рецепта без исполнения shell."""
    return normalize_recipe(path.read_bytes())[1]


def recipe_revision(root: Path) -> str:
    """Закреплённая ревизия source из рецепта без исполнения shell."""
    return recipe_values(root / RECIPE)["_revision"]


def check_seal(
    path: Path, fields: dict[bytes, re.Pattern[bytes]], approved: set[str]
) -> None:
    normalized, _ = normalize_recipe(path.read_bytes(), fields)
    if hashlib.sha256(normalized).hexdigest() not in approved:
        raise ValueError(
            "Изменён рецепт: требуется независимая проверка и обновление seal"
        )


def validate_recipe(path: Path) -> None:
    """Fail-closed seal: любое изменение исполняемого shell требует нового review.

    Не пытаемся распознавать произвольный Bash через blacklist: подстановки,
    функции и aliases делают такой анализ ненадёжным. Hash фиксирует целиком
    рецепт без hooks, автозапуска и сетевой установки engine. Вне hash остаются
    только значения снимка (`SNAPSHOT_FIELDS`), каждое под строгим regex:
    целостность самого архива обеспечивает `sha256sums`.
    """
    check_seal(
        path,
        SNAPSHOT_FIELDS,
        {"aa4ff55ff40c295591c5635f8964b24e820bd1a860d1f85a37c6d276a47b5b48"},
    )


def validate_git_recipe(path: Path) -> None:
    """Тот же seal для VCS-рецепта: вне hash только pkgver и pkgrel."""
    check_seal(
        path,
        GIT_SNAPSHOT_FIELDS,
        {"9a32c1fbbb9fcf6f21ce603c06e5d04333562128d23a669e9949f91abe936c44"},
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, nargs="?")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    validate_recipe(root / RECIPE)
    # Архив собран только из релизного рецепта: clean-VM gate и release
    # controller копируют проверку без VCS-рецепта, поэтому его seal — лишь
    # в режиме без аргументов.
    if args.archive:
        validate_archive(args.archive, root)
    else:
        validate_git_recipe(root / GIT_RECIPE)


if __name__ == "__main__":
    main()
