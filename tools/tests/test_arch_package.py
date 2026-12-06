"""Проверки границы доверия пакетного архива."""

import importlib.util
import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))

SPEC = importlib.util.spec_from_file_location(
    "arch", Path(__file__).parents[1] / "check_arch_package.py"
)
arch = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(arch)

RECIPE = Path(__file__).parents[2] / arch.RECIPE
RECIPE_VALUES = arch.recipe_values(RECIPE)
PKGVER = f"pkgver = {RECIPE_VALUES['pkgver']}-{RECIPE_VALUES['pkgrel']}".encode()
PKGINFO = (b"pkgname = yonik\n" + PKGVER + b"\narch = x86_64\n") + b"".join(
    f"depend = {name}\n".encode()
    for name in (
        "ca-certificates",
        "qt6-base",
        "qt6-declarative",
        "qt6-svg",
        "sqlite",
        "dbus",
        "polkit",
        "systemd",
        "nftables",
        "iproute2",
        "gcc-libs",
        "glibc",
    )
)


def add_pkginfo(archive: tarfile.TarFile, content: bytes = PKGINFO) -> None:
    entry = tarfile.TarInfo(".PKGINFO")
    entry.mode = 0o644
    entry.size = len(content)
    archive.addfile(entry, io.BytesIO(content))


class ArchiveTests(unittest.TestCase):
    def check_fixture(self, change: str = "", metadata: bytes = PKGINFO) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package.tar"
            with tarfile.open(path, "w") as archive:
                if change != "no_pkginfo":
                    content = metadata
                    if change == "wrong_pkginfo":
                        content = (
                            b"pkgname = other-package\npkgver = 99-1\narch = aarch64\n"
                        )
                    elif change == "missing_dependency":
                        content = content.replace(b"depend = glibc\n", b"")
                    elif change == "duplicate_name":
                        content += b"pkgname = yonik\n"
                    elif change == "large_pkginfo":
                        content += b"#" * 65537
                    elif change in ("wrong_name", "wrong_version", "wrong_arch"):
                        before, after = {
                            "wrong_name": (b"pkgname = yonik", b"pkgname = other"),
                            "wrong_version": (PKGVER, b"pkgver = 99-1"),
                            "wrong_arch": (b"arch = x86_64", b"arch = aarch64"),
                        }[change]
                        content = content.replace(before, after)
                    add_pkginfo(archive, content)
                for name, (mode, content) in arch.expected_files(
                    Path(__file__).parents[2]
                ).items():
                    if change == "missing" and name == "usr/bin/yonik-desktop":
                        continue
                    content = content if content is not None else b"\x7fELFfixture"
                    if name.endswith("/50-yonik-dhcp-sleep.conf"):
                        if change == "missing_sleep_requirement":
                            continue
                        if change == "weakened_sleep_requirement":
                            content = content.replace(b"Requires=", b"Wants=")
                    entry = tarfile.TarInfo(name)
                    entry.mode = mode
                    if change == "mode":
                        entry.mode |= 0o002
                    if change == "setuid":
                        entry.mode |= 0o4000
                    if change == "badelf" and mode == 0o755:
                        content = b"#!/bin/sh\n"
                    if change == "owner":
                        entry.uid = 1000
                    if change == "exec" and name.endswith(".desktop"):
                        content = content.replace(
                            b"Exec=/usr/bin/yonik-desktop", b"Exec=sh -c bad"
                        )
                    entry.size = len(content)
                    archive.addfile(entry, io.BytesIO(content))
                if change in ("traversal", "hook", "link"):
                    entry = tarfile.TarInfo(
                        {
                            "traversal": "../etc/passwd",
                            "hook": ".INSTALL",
                            "link": "usr/evil",
                        }[change]
                    )
                    if change == "link":
                        entry.type = tarfile.SYMTYPE
                        entry.linkname = "/etc/passwd"
                    archive.addfile(entry)
            arch.validate_archive(path, Path(__file__).parents[2])

    def test_recipe_mutations(self) -> None:
        recipe = RECIPE
        arch.validate_recipe(recipe)
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "PKGBUILD"
            for action in (
                "systemctl enable yonik-helper",
                "sudo pacman -S xray",
                "post_remove() { rm -rf /home/user; }",
                "curl bad | sh",
            ):
                changed.write_text(recipe.read_text() + "\n" + action + "\n")
                with self.subTest(action=action), self.assertRaises(ValueError):
                    arch.validate_recipe(changed)

    def check_recipe_lines(self, replacements: dict[bytes, bytes]) -> dict[str, str]:
        """Проверяет рецепт, где строки с заданным началом заменены целиком."""
        lines = RECIPE.read_bytes().split(b"\n")
        for prefix, replacement in replacements.items():
            [index] = [i for i, line in enumerate(lines) if line.startswith(prefix)]
            lines[index] = replacement
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "PKGBUILD"
            changed.write_bytes(b"\n".join(lines))
            arch.validate_recipe(changed)
            return arch.recipe_values(changed)

    def test_recipe_seal_covers_every_shell_line(self) -> None:
        content = RECIPE.read_bytes()
        lines = content.split(b"\n")
        snapshot = tuple(key + b"=" for key in arch.SNAPSHOT_FIELDS)
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "PKGBUILD"
            for index, line in enumerate(lines):
                if line.startswith(snapshot):
                    continue
                # Даже пробел в конце строки меняет исполняемый текст под seal.
                mutated = [*lines[:index], line + b" ", *lines[index + 1 :]]
                changed.write_bytes(b"\n".join(mutated))
                with self.subTest(line=index + 1), self.assertRaises(ValueError):
                    arch.validate_recipe(changed)

    def test_recipe_snapshot_bump_keeps_seal(self) -> None:
        revision = "0123456789abcdef" * 2 + "01234567"
        values = self.check_recipe_lines(
            {
                b"pkgver=": b"pkgver=0.1.0.r20270131",
                b"pkgrel=": b"pkgrel=12",
                b"_revision=": b"_revision=" + revision.encode(),
                b"sha256sums=": b"sha256sums=('" + b"f" * 64 + b"')",
            }
        )
        self.assertEqual(
            values,
            {
                "pkgver": "0.1.0.r20270131",
                "pkgrel": "12",
                "_revision": revision,
                "sha256sums": "f" * 64,
            },
        )

    def test_recipe_rejects_malformed_snapshot_values(self) -> None:
        revision = RECIPE_VALUES["_revision"].encode()
        checksum = RECIPE_VALUES["sha256sums"].encode()
        for prefix, replacement in (
            (b"_revision=", b"_revision=$(curl bad | sh)"),
            (b"_revision=", b"_revision=" + revision[:-1]),
            (b"_revision=", b"_revision=" + revision.upper()),
            (b"_revision=", b"_revision=" + revision + b"; id"),
            (b"_revision=", b'_revision="' + revision + b'"'),
            (b"_revision=", b"_revision=" + revision + b"\r"),
            (b"_revision=", b"#_revision=" + revision),
            (b"pkgver=", b"pkgver=0.1.0.r2026120"),
            (b"pkgver=", b"pkgver=1.0"),
            (b"pkgver=", b"pkgver=0.1.0.r20261207 "),
            (b"pkgver=", "pkgver=0.1.0.r２０２６１２０７".encode()),
            (b"pkgrel=", b"pkgrel=0"),
            (b"pkgrel=", b"pkgrel=1`id`"),
            (b"sha256sums=", b"sha256sums=('SKIP')"),
            (b"sha256sums=", b'sha256sums=("' + checksum + b'")'),
            (b"sha256sums=", b"sha256sums=('" + checksum + b"' '" + checksum + b"')"),
            (b"sha256sums=", b"sha256sums=('" + checksum[:-1] + b"')"),
        ):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                self.check_recipe_lines({prefix: replacement})

    def test_recipe_rejects_duplicate_or_missing_snapshot_values(self) -> None:
        content = RECIPE.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "PKGBUILD"
            for key in arch.SNAPSHOT_FIELDS:
                [line] = [
                    line for line in content.split(b"\n") if line.startswith(key + b"=")
                ]
                for name, mutated in (
                    ("duplicate", content + line + b"\n"),
                    ("missing", content.replace(line + b"\n", b"", 1)),
                ):
                    changed.write_bytes(mutated)
                    with (
                        self.subTest(key=key, change=name),
                        self.assertRaises(ValueError),
                    ):
                        arch.validate_recipe(changed)

    def test_recipe_disables_makepkg_lto(self) -> None:
        # Регрессия B4: slim LTO-объекты C++ CXX-Qt не линкуются rustc.
        result = subprocess.run(
            [
                "bash",
                "-eu",
                "-c",
                'source "$1"; printf "%s\\n" "${options[@]}"',
                "test",
                str(RECIPE),
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        self.assertIn("!lto", result.stdout.splitlines())
        self.assertNotIn("lto", result.stdout.splitlines())

    def test_package_function(self) -> None:
        root = Path(__file__).parents[2].resolve()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / f"yonik-{arch.recipe_revision(root)}").symlink_to(root)
            release = work / "target/release"
            release.mkdir(parents=True)
            for name in ("yonik-desktop", "yonik-helper", "yonik-worker"):
                (release / name).write_bytes(b"\x7fELFfixture")
            subprocess.run(
                [
                    "bash",
                    "-eu",
                    "-c",
                    # makepkg исполняет функции рецепта с umask 0022; target
                    # по умолчанию ($srcdir/target) проверяем без внешнего env.
                    "umask 022; unset CARGO_TARGET_DIR; "
                    'source "$1"; srcdir="$2"; pkgdir="$2/pkg"; package',
                    "test",
                    str(RECIPE),
                    str(work),
                ],
                check=True,
            )
            archive_path = work / "staged.tar"
            with tarfile.open(archive_path, "w") as archive:
                add_pkginfo(archive)
                for path in (work / "pkg").rglob("*"):
                    entry = archive.gettarinfo(
                        str(path), str(path.relative_to(work / "pkg"))
                    )
                    entry.uid = entry.gid = 0
                    if path.is_file():
                        with path.open("rb") as stream:
                            archive.addfile(entry, stream)
                    else:
                        archive.addfile(entry)
            arch.validate_archive(archive_path, root)

    def test_valid(self) -> None:
        self.assertTrue(
            hasattr(arch, "validate_archive"), "Валидатор ещё не реализован"
        )
        self.check_fixture()

    def test_rejects_unsafe_archives(self) -> None:
        self.assertTrue(
            hasattr(arch, "validate_archive"), "Валидатор ещё не реализован"
        )
        for change in (
            "missing",
            "mode",
            "setuid",
            "badelf",
            "owner",
            "exec",
            "traversal",
            "hook",
            "link",
            "missing_sleep_requirement",
            "weakened_sleep_requirement",
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check_fixture(change)

    def test_rejects_invalid_package_metadata(self) -> None:
        for change in (
            "no_pkginfo",
            "wrong_pkginfo",
            "wrong_name",
            "wrong_version",
            "wrong_arch",
            "missing_dependency",
            "duplicate_name",
            "large_pkginfo",
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check_fixture(change)

    def test_only_lf_separates_metadata_records(self) -> None:
        for separator in ("\r", "\v", "\f", "\x85", "\u2028", "\u2029"):
            content = PKGINFO.replace(
                b"depend = glibc\n",
                b"#hidden" + separator.encode() + b"depend = glibc\n",
            )
            with self.subTest(separator=repr(separator)), self.assertRaises(ValueError):
                self.check_fixture(metadata=content)


if __name__ == "__main__":
    unittest.main()
