"""Страж B4 в VM: объекты cc-rs без LTO-секций GCC."""

import importlib.util
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "arch_runner_lto", Path(__file__).parents[1] / "arch_clean_vm_build.py"
)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)

TOOLS = ("gcc", "readelf", "ar")


@unittest.skipUnless(
    all(shutil.which(tool) for tool in TOOLS), "нужны gcc, readelf и ar"
)
class LtoObjectScanTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "unit.c"
        self.source.write_text("int yonik_unit(void) { return 1; }\n")
        self.build = self.root / "build"
        (self.build / "crate-0123" / "out").mkdir(parents=True)

    def compile(self, name: str, *flags: str) -> Path:
        output = self.build / "crate-0123" / "out" / name
        subprocess.run(
            ["gcc", "-c", *flags, str(self.source), "-o", str(output)],
            check=True,
            timeout=30,
        )
        return output

    def archive(self, member: Path) -> None:
        subprocess.run(
            ["ar", "crs", str(member.with_name("libunit.a")), str(member)],
            check=True,
            timeout=30,
        )
        member.unlink()

    def scan(self) -> subprocess.CompletedProcess[str]:
        # Как в guest: set -e, вызов вне if, чтобы ошибки readelf не терялись.
        script = (
            "set -euo pipefail\n"
            + runner.LTO_OBJECT_SCAN
            + f"check_no_lto_objects '{self.build}'\n"
        )
        return subprocess.run(
            ["/bin/bash", "-c", script],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_plain_objects_pass(self) -> None:
        self.archive(self.compile("plain.o", "-O2"))
        self.compile("loose.o", "-O2")
        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("2 объектов без .gnu.lto_", result.stdout)

    def test_slim_lto_object_fails(self) -> None:
        self.compile("plain.o", "-O2")
        self.compile("lto.o", "-O2", "-flto=auto", "-fno-fat-lto-objects")
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lto.o", result.stderr)

    def test_lto_member_inside_archive_fails(self) -> None:
        # cc-rs складывает объекты в lib*.a: регрессию нужно видеть и там.
        self.archive(self.compile("lto.o", "-O2", "-flto=auto"))
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("libunit.a", result.stderr)

    def test_empty_build_dir_fails(self) -> None:
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("нет объектов", result.stderr)

    def test_non_elf_object_fails_closed(self) -> None:
        (self.build / "crate-0123" / "out" / "bitcode.o").write_bytes(b"BC\xc0\xde")
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)

    def test_guest_script_runs_scan_on_cargo_build_dir(self) -> None:
        source = (Path(__file__).parents[1] / "arch_clean_vm_build.py").read_text()
        self.assertIn(
            "check_no_lto_objects /home/builder/task/target/release/build", source
        )


if __name__ == "__main__":
    unittest.main()
