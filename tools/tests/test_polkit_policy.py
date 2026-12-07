"""Контракт polkit-политики helper: действия, неявные разрешения и установка."""

import fnmatch
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICY_DIR = ROOT / "packaging/polkit"
POLICY_NAME = "cloud.highpriority.yonik.policy"
POLICY = POLICY_DIR / POLICY_NAME
HELPER_SOURCE = ROOT / "crates/yonik-linux/src/helper/mod.rs"
RECIPES = (
    ROOT / "packaging/arch/PKGBUILD",
    ROOT / "packaging/debian/build.sh",
    ROOT / "packaging/fedora/yonik-helper.spec",
    ROOT / "packaging/standalone/stage.sh",
)
FEDORA_SPEC = ROOT / "packaging/fedora/yonik-helper.spec"
DOCTYPE = (
    '<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy '
    'Configuration 1.0//EN"'
)
XML_LANG = "{http://www.w3.org/XML/1998/namespace}lang"
# Активная локальная сессия без пароля; удалённые (SSH) и неактивные сессии — отказ.
EXPECTED_DEFAULTS = {
    "allow_any": "no",
    "allow_inactive": "no",
    "allow_active": "yes",
}
ACTION_ID_IN_CODE = re.compile(
    r'Self::(?:ManageNetwork|UnlockNetwork)\s*=>\s*"([^"]+)"'
)
# Источник установки: packaging/polkit/…, "$packaging/polkit/…",
# "$packaging_dir/polkit/…" (с glob либо явным именем).
POLICY_SOURCE = re.compile(r'packaging(?:_dir)?"?/polkit/([^\s"\']+)')


def code_action_ids() -> set[str]:
    return set(ACTION_ID_IN_CODE.findall(HELPER_SOURCE.read_text(encoding="utf-8")))


def logical_lines(text: str) -> list[str]:
    """Склеивает shell-продолжения строк, чтобы источник и цель были рядом."""
    return text.replace("\\\n", " ").splitlines()


class PolkitPolicyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw = POLICY.read_text(encoding="utf-8")
        cls.root = ET.fromstring(cls.raw)
        cls.actions = {
            action.get("id"): action for action in cls.root.findall("action")
        }

    def test_document_is_polkit_policyconfig(self) -> None:
        self.assertIn(DOCTYPE, self.raw)
        self.assertEqual(self.root.tag, "policyconfig")
        self.assertEqual(len(self.root.findall("action")), len(self.actions))

    def test_actions_match_helper_network_action_ids(self) -> None:
        in_code = code_action_ids()
        self.assertEqual(
            in_code,
            {
                "cloud.highpriority.tofu.manage-network",
                "cloud.highpriority.tofu.unlock-network",
            },
        )
        self.assertEqual(set(self.actions), in_code)

    def test_defaults_allow_only_active_local_session(self) -> None:
        for action_id, action in self.actions.items():
            with self.subTest(action=action_id):
                defaults = action.findall("defaults")
                self.assertEqual(len(defaults), 1)
                values = {
                    child.tag: (child.text or "").strip() for child in defaults[0]
                }
                self.assertEqual(len(defaults[0]), len(EXPECTED_DEFAULTS))
                self.assertEqual(values, EXPECTED_DEFAULTS)

    def test_texts_have_default_and_russian_variants(self) -> None:
        for action_id, action in self.actions.items():
            for tag in ("description", "message"):
                with self.subTest(action=action_id, tag=tag):
                    languages = [element.get(XML_LANG) for element in action.iter(tag)]
                    self.assertCountEqual(languages, [None, "ru"])
                    for element in action.iter(tag):
                        self.assertTrue((element.text or "").strip())

    def test_policy_directory_contains_only_this_policy(self) -> None:
        self.assertEqual(
            sorted(path.name for path in POLICY_DIR.iterdir()), [POLICY_NAME]
        )

    def test_every_recipe_installs_exactly_this_policy(self) -> None:
        available = [path.name for path in POLICY_DIR.iterdir()]
        for recipe in RECIPES:
            with self.subTest(recipe=recipe.relative_to(ROOT).as_posix()):
                installs = [
                    line
                    for line in logical_lines(recipe.read_text(encoding="utf-8"))
                    if POLICY_SOURCE.search(line)
                ]
                self.assertTrue(installs, "рецепт не устанавливает polkit-политику")
                for line in installs:
                    self.assertIn("install", line)
                    # Fedora пишет %{_datadir}, остальные — /usr/share.
                    self.assertIn("/polkit-1/actions", line)
                    for pattern in POLICY_SOURCE.findall(line):
                        self.assertEqual(
                            fnmatch.filter(available, pattern), [POLICY_NAME]
                        )

    def test_fedora_files_list_names_this_policy(self) -> None:
        self.assertIn(
            f"%{{_datadir}}/polkit-1/actions/{POLICY_NAME}",
            FEDORA_SPEC.read_text(encoding="utf-8"),
        )


if __name__ == "__main__":
    unittest.main()
