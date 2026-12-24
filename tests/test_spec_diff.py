"""Stdlib unittest suite for Roadmap #2: PR spec-diff Z3 witness examples."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from witness.cli import diff_command
from witness.confirm import ConfirmationResult
from witness.draft import DraftSpec
from witness.lock import lock_spec, write_locked_spec
from witness.spec_diff import (
    diff_locked_specs,
    diff_spec_against_git_ref,
    format_spec_diff_markdown,
    format_spec_diff_text,
)


def _fee_spec(*, requires: list[str], ensures: list[str]) -> DraftSpec:
    return DraftSpec(
        method_name="ApplyCap",
        parameters=[{"name": "amount", "type": "int"}],
        return_name="fee",
        return_type="int",
        requires=requires,
        ensures=ensures,
    )


class TestSpecDiff(unittest.TestCase):
    def test_spec_diff_weakened_and_strengthened_postcondition(self) -> None:
        strict = _fee_spec(
            requires=["amount >= 0"],
            ensures=["fee == (if amount > 100 then 100 else amount)"],
        )
        weak = _fee_spec(
            requires=["amount >= 0"],
            ensures=["0 <= fee && fee <= 100"],
        )

        rep_weak = diff_locked_specs(strict, weak)
        self.assertFalse(rep_weak.equivalent)
        new_allows = [w for w in rep_weak.witnesses if w.direction == "new_allows"]
        self.assertTrue(new_allows and new_allows[0].constructively_verified)
        self.assertIsNotNone(new_allows[0].output)

        rep_strong = diff_locked_specs(weak, strict)
        self.assertFalse(rep_strong.equivalent)
        old_allows = [w for w in rep_strong.witnesses if w.direction == "old_allows"]
        self.assertTrue(old_allows and old_allows[0].constructively_verified)

    def test_spec_diff_widened_precondition_and_equivalent_rewrite(self) -> None:
        narrow = _fee_spec(requires=["amount > 0"], ensures=["fee == amount"])
        wide = _fee_spec(requires=["amount >= 0"], ensures=["fee == amount"])

        rep = diff_locked_specs(narrow, wide)
        self.assertFalse(rep.equivalent)
        widened = [w for w in rep.witnesses if w.direction == "precondition_widened"]
        self.assertTrue(widened and widened[0].constructively_verified)
        self.assertEqual(widened[0].inputs["amount"], "0")
        md = format_spec_diff_markdown(rep)
        self.assertIn("### Witness Spec Diff: `ApplyCap`", md)
        self.assertIn("precondition_widened", md)
        self.assertIn("BEHAVIOR CHANGED", format_spec_diff_text(rep))

        eq1 = _fee_spec(requires=["amount >= 0"], ensures=["fee == amount + 0"])
        eq2 = _fee_spec(requires=["amount >= 0"], ensures=["fee == amount"])
        eq_rep = diff_locked_specs(eq1, eq2)
        self.assertTrue(eq_rep.equivalent)
        self.assertEqual(eq_rep.witnesses, [])

    def test_spec_diff_git_ref_and_cli_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)

            old_spec = _fee_spec(requires=["amount > 0"], ensures=["fee == amount"])
            new_spec = _fee_spec(requires=["amount >= 0"], ensures=["fee == amount"])
            lock_v1 = lock_spec(old_spec, "positive amount", ConfirmationResult(all_accepted=True, decisions=[]))
            write_locked_spec(lock_v1, specs_dir=tmp_path / "specs")
            subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
            subprocess.run(["git", "commit", "-m", "v1"], cwd=tmp_path, check=True, capture_output=True)

            lock_v2 = lock_spec(new_spec, "non-negative amount", ConfirmationResult(all_accepted=True, decisions=[]))
            spec_path_v2 = write_locked_spec(lock_v2, specs_dir=tmp_path / "specs")

            rep = diff_spec_against_git_ref(spec_path_v2, git_ref="HEAD", repo_root=tmp_path)
            self.assertFalse(rep.equivalent)
            self.assertTrue(
                any(w.direction == "precondition_widened" and w.constructively_verified for w in rep.witnesses)
            )

            buf = io.StringIO()
            old_path = tmp_path / "old.locked.json"
            old_path.write_text(
                subprocess.check_output(["git", "show", "HEAD:specs/ApplyCap.locked.json"], cwd=tmp_path, text=True)
            )
            with redirect_stdout(buf):
                rc = diff_command(old_path, spec_path_v2, output_format="json")
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["method_name"], "ApplyCap")
            self.assertFalse(payload["equivalent"])


if __name__ == "__main__":
    unittest.main()
