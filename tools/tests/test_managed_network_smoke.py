"""Обязательная изоляция для настоящих privileged network-тестов."""

from __future__ import annotations

import io
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from managed_network_smoke import CASES, command, main  # noqa: E402


class BoundaryTests(unittest.TestCase):
    def test_every_case_has_exact_test_inside_full_isolation(self) -> None:
        for case, test in CASES.items():
            with self.subTest(case=case):
                args = command(Path("/test-binary"), case)
                self.assertEqual(args[0], "/usr/bin/unshare")
                for required in (
                    "--user",
                    "--net",
                    "--mount",
                    "--pid",
                    "--fork",
                    "--mount-proc",
                ):
                    self.assertIn(required, args)
                if case not in {"worker-tun", "public-direct"}:
                    self.assertIn("--map-root-user", args)
                self.assertEqual(
                    args[-5:],
                    ["/test-binary", "--ignored", "--exact", test, "--nocapture"],
                )

    def test_cli_cannot_select_arbitrary_test_or_direct_worker(self) -> None:
        for extra in (
            ["--case", "arbitrary"],
            ["--case", "owned-tun", "--worker-namespace", "0"],
        ):
            with (
                self.subTest(extra=extra),
                patch.object(sys, "argv", ["smoke", sys.executable, *extra]),
                patch("managed_network_smoke.run_sandbox") as run,
                redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as error:
                    main()
                self.assertEqual(error.exception.code, 2)
                run.assert_not_called()

    def test_valid_cli_calls_only_isolated_runner(self) -> None:
        with (
            patch.object(sys, "argv", ["smoke", sys.executable, "--case", "owned-tun"]),
            patch("managed_network_smoke.run_sandbox") as run,
        ):
            self.assertEqual(main(), 0)
            self.assertEqual(run.call_args.args[0][0], "/usr/bin/unshare")


class CompiledCaseTests(unittest.TestCase):
    def test_compiled_case_requires_explicit_engine_and_binary(self) -> None:
        with (
            patch.object(
                sys, "argv", ["smoke", sys.executable, "--case", "compiled-tun"]
            ),
            patch("managed_network_smoke.run_sandbox") as run,
        ):
            with self.assertRaises(ValueError):
                main()
            run.assert_not_called()

    def test_compiled_case_passes_only_validated_engine_metadata_inside_namespace(
        self,
    ) -> None:
        import json

        with (
            patch.object(
                sys,
                "argv",
                [
                    "smoke",
                    sys.executable,
                    "--case",
                    "compiled-tun",
                    "--engine",
                    "xray",
                    "--engine-binary",
                    sys.executable,
                ],
            ),
            patch("managed_network_smoke.run_sandbox") as run,
        ):
            self.assertEqual(main(), 0)
            args = run.call_args.args[0]
            self.assertEqual(args[0], "/usr/bin/unshare")
            metadata = json.loads(args[-6])
            self.assertEqual(metadata["engine"], "xray")
            self.assertEqual(
                metadata["engine_binary"], str(Path(sys.executable).resolve())
            )

    def test_engine_options_are_rejected_for_non_engine_cases(self) -> None:
        with (
            patch.object(
                sys,
                "argv",
                [
                    "smoke",
                    sys.executable,
                    "--case",
                    "owned-tun",
                    "--engine",
                    "xray",
                    "--engine-binary",
                    sys.executable,
                ],
            ),
            patch("managed_network_smoke.run_sandbox") as run,
        ):
            with self.assertRaises(ValueError):
                main()
            run.assert_not_called()


class UnsupportedCaseTests(unittest.TestCase):
    def test_unpatched_case_accepts_only_explicit_sing_box_binary(self) -> None:
        with (
            patch.object(
                sys,
                "argv",
                [
                    "smoke",
                    sys.executable,
                    "--case",
                    "unsupported-tun",
                    "--engine",
                    "xray",
                    "--engine-binary",
                    sys.executable,
                ],
            ),
            patch("managed_network_smoke.run_sandbox") as run,
        ):
            with self.assertRaises(ValueError):
                main()
            run.assert_not_called()


class WorkerCaseTests(unittest.TestCase):
    def test_worker_namespace_maps_a_distinct_uid_for_root_and_regular_callers(
        self,
    ) -> None:
        with patch("managed_network_smoke.os.geteuid", return_value=0):
            root_args = command(Path("/test-binary"), "worker-tun")
        self.assertIn("--map-users=0:0:2", root_args)
        self.assertIn("--map-groups=0:0:2", root_args)
        self.assertNotIn("--map-root-user", root_args)
        with patch("managed_network_smoke.os.geteuid", return_value=1000):
            args = command(Path("/test-binary"), "worker-tun")
        self.assertIn("--map-auto", args)
        self.assertIn("--map-root-user", args)

    def test_worker_requires_explicit_binary_and_engine_inside_namespace(self) -> None:
        import json

        base = [
            "smoke",
            sys.executable,
            "--case",
            "worker-tun",
            "--engine",
            "xray",
            "--engine-binary",
            sys.executable,
        ]
        with (
            patch.object(sys, "argv", base),
            patch("managed_network_smoke.run_sandbox") as run,
        ):
            with self.assertRaises(ValueError):
                main()
            run.assert_not_called()
        with (
            patch.object(sys, "argv", [*base, "--worker-binary", sys.executable]),
            patch("managed_network_smoke.run_sandbox") as run,
        ):
            self.assertEqual(main(), 0)
            args = run.call_args.args[0]
            self.assertEqual(args[0], "/usr/bin/unshare")
            metadata = json.loads(args[-6])
            self.assertEqual(
                metadata["worker_binary"], str(Path(sys.executable).resolve())
            )
            self.assertEqual(metadata["engine"], "xray")

    def test_other_cases_cannot_inject_worker_binary(self) -> None:
        with (
            patch.object(
                sys,
                "argv",
                [
                    "smoke",
                    sys.executable,
                    "--case",
                    "owned-tun",
                    "--worker-binary",
                    sys.executable,
                ],
            ),
            patch("managed_network_smoke.run_sandbox") as run,
        ):
            with self.assertRaises(ValueError):
                main()
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
