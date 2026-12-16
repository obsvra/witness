"""Regression tests for Launch-Night Polish Pass (bugs #1-#2 & §2.6 governance)."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from witness.build import BuildResult, format_js_import_path
from witness.cli import build_command
from witness.confirm import Decision, _NOTICED_LOG_PATHS, _log_decision
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.envfile import load_env
from witness.ui import InterviewSession


class TestPolishPass(unittest.TestCase):
    def test_format_js_import_path_never_prepends_dot_slash_to_absolute(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp) / "workspace"
            cwd.mkdir()
            inside = cwd / "dist" / "verified" / "split_payment.mjs"
            self.assertEqual(format_js_import_path(inside, cwd), "./dist/verified/split_payment.mjs")

            outside = Path(tmp) / "other" / "div_floor.mjs"
            specifier = format_js_import_path(outside, cwd)
            self.assertFalse(specifier.startswith(".//"), f"Malformed specifier: {specifier}")
            self.assertEqual(specifier, outside.as_posix())
            self.assertEqual(format_js_import_path(Path("dist/verified/foo.mjs"), cwd), "./dist/verified/foo.mjs")

    def test_build_command_js_import_hint_with_absolute_out_has_no_double_slash(self):
        with tempfile.TemporaryDirectory() as tmp:
            abs_out = Path(tmp) / "divt" / "dist"
            fake_res = BuildResult(
                success=True,
                target="js",
                method_name="DivFloor",
                out_dir=abs_out,
                wrapper_path=abs_out / "div_floor.mjs",
                artifact_dir=abs_out / "_dafny_artifacts" / "div_floor_js",
            )
            buf = io.StringIO()
            with patch("witness.cli.build_verified", return_value=fake_res), redirect_stdout(buf):
                rc = build_command(Path("dummy.dfy"), target="js", out_dir=abs_out)
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertNotIn(".//", out)
            self.assertIn(f'from "{(abs_out / "div_floor.mjs").as_posix()}"', out)

    def test_confirm_logging_emits_one_line_stderr_notice_when_enabled(self):
        spec = DraftSpec(
            method_name="Split",
            parameters=[{"name": "n", "type": "nat"}],
            return_name="res",
            return_type="nat",
            requires=[],
            ensures=["res == n"],
        )
        finding = Finding(
            category="A",
            inputs={"n": "0"},
            output="0",
            spec_justification="n == 0",
            human_concern="Zero returns zero.",
            gate_passed=True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "confirmations.jsonl"
            _NOTICED_LOG_PATHS.discard(log_file.resolve())

            err_off = io.StringIO()
            with patch.dict(os.environ, {"WITNESS_LOG_CONFIRMATIONS": "false"}, clear=False), redirect_stderr(err_off):
                _log_decision(spec, Decision(finding=finding, accepted=True), log_file)
            self.assertFalse(log_file.exists())
            self.assertEqual(err_off.getvalue(), "")

            err_on = io.StringIO()
            with patch.dict(os.environ, {"WITNESS_LOG_CONFIRMATIONS": "true"}, clear=False), redirect_stderr(err_on):
                _log_decision(spec, Decision(finding=finding, accepted=True), log_file)
                _log_decision(spec, Decision(finding=finding, accepted=False), log_file)
            self.assertTrue(log_file.exists())
            notice_lines = [ln for ln in err_on.getvalue().splitlines() if "Confirmation logging enabled" in ln]
            self.assertEqual(len(notice_lines), 1)
            self.assertIn(str(log_file), notice_lines[0])

    def test_envfile_defaults_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".witness.env.defaults").write_text("WITNESS_LOG_CONFIRMATIONS=true\nFOO=from_defaults\n")
            (root / ".env").write_text("FOO=from_dotenv\n")
            with patch("witness.envfile._REPO_ROOT", root), patch.dict(os.environ, {"BAR": "from_env"}, clear=True):
                prev_cwd = os.getcwd()
                os.chdir(root)
                try:
                    load_env()
                finally:
                    os.chdir(prev_cwd)
                self.assertEqual(os.environ.get("WITNESS_LOG_CONFIRMATIONS"), "true")
                self.assertEqual(os.environ.get("FOO"), "from_dotenv")
                self.assertEqual(os.environ.get("BAR"), "from_env")

    def test_interview_session_summary_exposes_updated_at_and_stage_message(self):
        sess = InterviewSession(id="abc123", requirement="Test rule")
        sess.add_event("Failed proof check")
        summary = sess.summary()
        self.assertIn("updated_at", summary)
        self.assertEqual(summary["stage_message"], "Failed proof check")


if __name__ == "__main__":
    unittest.main()
