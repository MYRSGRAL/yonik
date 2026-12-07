"""Проверки VCS-рецепта yonik-git: seal, pkgver() и совпадение с релизным."""

import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parents[2]
SPEC = importlib.util.spec_from_file_location(
    "arch", ROOT / "tools/check_arch_package.py"
)
arch = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(arch)

RECIPE = ROOT / arch.RECIPE
GIT_RECIPE = ROOT / arch.GIT_RECIPE
# Единственные допустимые различия функций: каталог исходников и способ
# узнать ревизию (в релизном рецепте она закреплена, в VCS берётся из git).
RELEASE_TO_GIT = (
    ('"$srcdir/yonik-$_revision"', '"$srcdir/yonik"'),
    ('"0.1.0+$_revision"', '"0.1.0+$(git rev-parse HEAD)"'),
)
SHARED_ARRAYS = ("arch", "license", "depends", "optdepends", "options")


def bash(recipe: Path, script: str) -> str:
    """Исполняет script после source рецепта без внешнего окружения сборки."""
    return subprocess.run(
        ["bash", "-eu", "-c", 'source "$1"; ' + script, "test", str(recipe)],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout


def array(recipe: Path, name: str) -> list[str]:
    output = bash(recipe, f'printf "%s\\0" "${{{name}[@]}}"')
    return output.split("\0")[:-1]


def mutated_recipe(directory: str, replacements: dict[bytes, bytes]) -> Path:
    """Копия VCS-рецепта, где строки с заданным началом заменены целиком."""
    lines = GIT_RECIPE.read_bytes().split(b"\n")
    for prefix, replacement in replacements.items():
        [index] = [i for i, line in enumerate(lines) if line.startswith(prefix)]
        lines[index] = replacement
    changed = Path(directory) / "PKGBUILD"
    changed.write_bytes(b"\n".join(lines))
    return changed


class GitRecipeTests(unittest.TestCase):
    def test_functions_match_release_recipe(self) -> None:
        functions = "declare -f build package"
        release = bash(RECIPE, functions)
        for before, after in RELEASE_TO_GIT:
            self.assertIn(before, release)
            release = release.replace(before, after)
        self.assertNotIn("_revision", release)
        self.assertEqual(bash(GIT_RECIPE, functions), release)

    def test_metadata_matches_release_recipe(self) -> None:
        for name in SHARED_ARRAYS:
            with self.subTest(array=name):
                self.assertEqual(array(GIT_RECIPE, name), array(RECIPE, name))
        self.assertIn("!lto", array(GIT_RECIPE, "options"))
        self.assertEqual(
            array(GIT_RECIPE, "makedepends"), ["git", *array(RECIPE, "makedepends")]
        )
        self.assertEqual(array(GIT_RECIPE, "pkgname"), ["yonik-git"])
        self.assertEqual(array(GIT_RECIPE, "provides"), ["yonik"])
        self.assertEqual(array(GIT_RECIPE, "conflicts"), ["yonik"])
        self.assertEqual(
            array(GIT_RECIPE, "source"),
            ["yonik::git+https://github.com/MYRSGRAL/yonik.git#branch=main"],
        )
        self.assertEqual(array(GIT_RECIPE, "sha256sums"), ["SKIP"])

    def test_pkgver_output_keeps_seal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory) / "src/yonik"
            repository.mkdir(parents=True)
            # Дата коммита в UTC уже 1 февраля: pkgver() не зависит от TZ сборщика.
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_DATE": "2027-01-31T23:30:00-03:00",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
                "TZ": "America/Sao_Paulo",
            }
            git = ["git", "-C", str(repository)]
            subprocess.run([*git, "init", "-q"], check=True, env=env)
            for message in ("first", "second"):
                subprocess.run(
                    [*git, "commit", "-q", "--allow-empty", "-m", message],
                    check=True,
                    env=env,
                )
            head = subprocess.run(
                [*git, "rev-parse", "--short=7", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
                env=env,
            ).stdout.strip()
            version = subprocess.run(
                [
                    "bash",
                    "-eu",
                    "-c",
                    'source "$1"; srcdir="$2"; pkgver',
                    "test",
                    str(GIT_RECIPE),
                    str(Path(directory) / "src"),
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
                env=env,
            ).stdout
            self.assertEqual(version, f"0.1.0.r20270201.2.g{head}")
            # makepkg после pkgver() переписывает pkgver и сбрасывает pkgrel=1.
            changed = mutated_recipe(
                directory,
                {b"pkgver=": b"pkgver=" + version.encode(), b"pkgrel=": b"pkgrel=1"},
            )
            arch.validate_git_recipe(changed)

    def test_seal_accepts_recipe(self) -> None:
        arch.validate_git_recipe(GIT_RECIPE)
        values = arch.normalize_recipe(
            GIT_RECIPE.read_bytes(), arch.GIT_SNAPSHOT_FIELDS
        )[1]
        self.assertEqual(set(values), {"pkgver", "pkgrel"})

    def test_seal_covers_every_shell_line(self) -> None:
        lines = GIT_RECIPE.read_bytes().split(b"\n")
        snapshot = tuple(key + b"=" for key in arch.GIT_SNAPSHOT_FIELDS)
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "PKGBUILD"
            for index, line in enumerate(lines):
                if line.startswith(snapshot):
                    continue
                mutated = [*lines[:index], line + b" ", *lines[index + 1 :]]
                changed.write_bytes(b"\n".join(mutated))
                with self.subTest(line=index + 1), self.assertRaises(ValueError):
                    arch.validate_git_recipe(changed)
            for action in ("systemctl enable yonik-helper", "curl bad | sh"):
                changed.write_bytes(GIT_RECIPE.read_bytes() + action.encode() + b"\n")
                with self.subTest(action=action), self.assertRaises(ValueError):
                    arch.validate_git_recipe(changed)

    def test_seal_rejects_malformed_values(self) -> None:
        for prefix, replacement in (
            (b"pkgver=", b"pkgver=$(curl bad | sh)"),
            (b"pkgver=", b"pkgver=0.1.0.r20261111"),
            (b"pkgver=", b"pkgver=0.1.0.r20261206.0.g1393581"),
            (b"pkgver=", b"pkgver=0.1.0.r20261206.1825.g139358"),
            (b"pkgver=", b"pkgver=0.1.0.r20261206.1825.G1393581"),
            (b"pkgver=", b"pkgver=0.1.0.r20261206.1825.g1393581; id"),
            (b"pkgver=", b"pkgver=0.1.0.r20261206.1825.g1393581\r"),
            (b"pkgrel=", b"pkgrel=0"),
            (b"pkgrel=", b"pkgrel=1`id`"),
        ):
            with (
                self.subTest(replacement=replacement),
                tempfile.TemporaryDirectory() as directory,
                self.assertRaises(ValueError),
            ):
                arch.validate_git_recipe(
                    mutated_recipe(directory, {prefix: replacement})
                )

    def test_seal_rejects_duplicate_or_missing_values(self) -> None:
        content = GIT_RECIPE.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "PKGBUILD"
            for key in arch.GIT_SNAPSHOT_FIELDS:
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
                        arch.validate_git_recipe(changed)

    def test_release_seal_rejects_git_recipe(self) -> None:
        # Seal-ы не взаимозаменяемы: VCS-рецепт не проходит как релизный.
        with self.assertRaises(ValueError):
            arch.validate_recipe(GIT_RECIPE)


def load_checker_copy(root: Path, with_git_recipe: bool) -> object:
    """Копия checker в каталоге-корне, как его переносят clean-VM gate и release."""
    files = [Path("tools/check_arch_package.py"), Path(arch.RECIPE)]
    if with_git_recipe:
        files.append(Path(arch.GIT_RECIPE))
    for relative in files:
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, root / relative)
    spec = importlib.util.spec_from_file_location(
        "arch_copy", root / "tools/check_arch_package.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class MainTests(unittest.TestCase):
    def test_archive_mode_does_not_require_git_recipe(self) -> None:
        # Clean-VM gate передаёт гостю только релизный рецепт и checker.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            checker = load_checker_copy(root, with_git_recipe=False)
            archive = root / "yonik.pkg.tar.zst"
            with (
                mock.patch.object(checker, "validate_archive") as validate,
                mock.patch("sys.argv", ["check_arch_package.py", str(archive)]),
            ):
                checker.main()
            validate.assert_called_once_with(archive, root)

    def test_no_arguments_checks_both_seals(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            checker = load_checker_copy(root, with_git_recipe=True)
            with mock.patch("sys.argv", ["check_arch_package.py"]):
                checker.main()
            (root / arch.GIT_RECIPE).write_bytes(
                GIT_RECIPE.read_bytes() + b"curl bad | sh\n"
            )
            with (
                mock.patch("sys.argv", ["check_arch_package.py"]),
                self.assertRaises(ValueError),
            ):
                checker.main()


if __name__ == "__main__":
    unittest.main()
