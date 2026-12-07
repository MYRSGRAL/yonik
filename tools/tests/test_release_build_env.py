"""Страж B4 в CI: release build_env не пропускает флаги C/C++ из makepkg."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release_controller as c

# makepkg экспортирует их с -flto; cc-rs подмешивает их в объекты CXX-Qt.
C_TOOLCHAIN_FLAGS = ("CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS")


class BuildEnvCompilerFlagsTest(unittest.TestCase):
    def test_c_toolchain_flags_are_dropped(self) -> None:
        caller = dict.fromkeys(C_TOOLCHAIN_FLAGS, "-flto=auto")
        # Ключ без запрещённого префикса должен пройти: фильтр не пустой.
        caller["RELEASE_ENV_PROBE"] = "kept"
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, caller):
                env = c.build_env(Path(directory), "a" * 40)
        for name in C_TOOLCHAIN_FLAGS:
            self.assertNotIn(name, env)
        self.assertEqual(env.get("RELEASE_ENV_PROBE"), "kept")


if __name__ == "__main__":
    unittest.main()
