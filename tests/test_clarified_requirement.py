"""Stdlib unittest suite for Roadmap #6 (§3.5): human-clarified requirement artifact."""

from __future__ import annotations

import base64
import html
import json
import tempfile
import unittest
from pathlib import Path

from tests.test_bundle import _MANIFEST_SCHEMA_PATH, _assert_valid_schema_doc
from tests.test_horizontal_build import _resolve_dafny, _resolve_java_tools
from witness.bundle import (
    build_jvm_bundle,
    generate_signing_keypair,
    verify_bundle,
)
from witness.clarify import (
    CLARIFIED_REQUIREMENT_FILENAME,
    draft_clarified_requirement_from_locks,
    validate_clarified_requirement,
)
from witness.cli import clarify_command
from witness.statement import generate_statement

REPO_ROOT = Path(__file__).resolve().parent.parent
CLARIFIED_SCHEMA_PATH = REPO_ROOT / "schemas" / "clarified-requirement.v1.schema.json"


class TestClarifiedRequirementArtifact(unittest.TestCase):
    def test_draft_and_validate_clarified_requirement_rejects_is_proven_true(self) -> None:
        lock_path = REPO_ROOT / "specs" / "SplitPayment.locked.json"
        schema = json.loads(CLARIFIED_SCHEMA_PATH.read_text(encoding="utf-8"))

        draft = draft_clarified_requirement_from_locks([lock_path], author="kevin")
        _assert_valid_schema_doc(draft, schema)
        self.assertEqual(validate_clarified_requirement(draft), [])
        self.assertIs(draft["is_proven"], False)
        self.assertFalse(draft["human_edited"])
        self.assertIn("NOT a formally verified artifact", draft["disclaimer"])

        # Attempting to mark prose requirement as proven MUST fail closed
        bad_proven = dict(draft, is_proven=True)
        errs = validate_clarified_requirement(bad_proven)
        self.assertTrue(any("is_proven" in e for e in errs))

        # Blank author / blank clarified text MUST fail closed
        self.assertTrue(validate_clarified_requirement(dict(draft, author="   ")))
        self.assertTrue(validate_clarified_requirement(dict(draft, clarified_requirement="")))

    @unittest.skipIf(
        _resolve_dafny() is None or any(t is None for t in _resolve_java_tools()),
        "Pinned Dafny or JDK not available",
    )
    def test_signed_bundle_with_clarified_requirement_statement_and_tamper_detection(self) -> None:
        jvm_schema = json.loads(_MANIFEST_SCHEMA_PATH.read_text(encoding="utf-8"))
        clar_schema = json.loads(CLARIFIED_SCHEMA_PATH.read_text(encoding="utf-8"))
        dfy_path = REPO_ROOT / "src" / "split_payment.dfy"
        lock_path = REPO_ROOT / "specs" / "SplitPayment.locked.json"

        with tempfile.TemporaryDirectory(prefix="witness_clarify_") as tmp:
            tmp_path = Path(tmp)
            keys_dir = tmp_path / "keys"
            priv = keys_dir / "ed25519.pem"
            pub = keys_dir / "ed25519.pub.pem"
            generate_signing_keypair(priv, pub, algorithm="ed25519")

            clar_path = tmp_path / CLARIFIED_REQUIREMENT_FILENAME
            edited_prose = (
                "Split N >= 0 cents evenly across k > 0 recipients so shares sum to N, "
                "differ by at most 1 cent, and any extra cents go to the earlier recipients."
            )
            rc = clarify_command([lock_path], out_path=clar_path, author="Kevin Krom", edited_text=edited_prose)
            self.assertEqual(rc, 0)
            clar_obj = json.loads(clar_path.read_text(encoding="utf-8"))
            _assert_valid_schema_doc(clar_obj, clar_schema)
            self.assertTrue(clar_obj["human_edited"])

            # Refuse invalid clarified artifact claiming is_proven: true
            bad_path = tmp_path / "bad_clarified.json"
            bad_path.write_text(json.dumps(dict(clar_obj, is_proven=True)), encoding="utf-8")
            refused = build_jvm_bundle(
                [dfy_path],
                out_dir=tmp_path / "bad_bundle",
                signing_key=priv,
                clarified_requirement_path=bad_path,
            )
            self.assertFalse(refused.success)
            self.assertIn("is_proven", refused.error or "")

            # Valid signed bundle includes clarified-requirement.json in manifest & in-toto subject[]
            bundle_dir = tmp_path / "good_bundle"
            res = build_jvm_bundle(
                [dfy_path],
                out_dir=bundle_dir,
                signing_key=priv,
                clarified_requirement_path=clar_path,
            )
            self.assertTrue(res.success, msg=res.error)
            self.assertIsNotNone(res.clarified_requirement_path)
            assert res.manifest_path and res.sig_path

            manifest = json.loads(res.manifest_path.read_text(encoding="utf-8"))
            _assert_valid_schema_doc(manifest, jvm_schema)
            self.assertEqual(manifest["clarified_requirement_file"], CLARIFIED_REQUIREMENT_FILENAME)

            sig_obj = json.loads(res.sig_path.read_text(encoding="utf-8"))
            stmt = json.loads(base64.b64decode(sig_obj["dsseEnvelope"]["payload"]).decode("utf-8"))
            subj_names = {s["name"] for s in stmt["subject"]}
            self.assertIn(CLARIFIED_REQUIREMENT_FILENAME, subj_names)

            ver = verify_bundle(bundle_dir, public_key=pub)
            self.assertTrue(ver.valid, msg="\n".join(ver.errors))

            # Witness Statement renders side-by-side HTML and Markdown with explicit unproven label
            st_html = generate_statement(bundle_dir, public_key=pub, output_format="html")
            self.assertTrue(st_html.success, msg="\n".join(st_html.errors))
            self.assertIn("HUMAN-EDITED DRAFT", st_html.content)
            self.assertIn("NOT FORMALLY PROVEN", st_html.content)
            self.assertIn("NOT a formally verified artifact", st_html.content)
            self.assertIn("Kevin Krom", st_html.content)
            self.assertIn(html.escape(edited_prose), st_html.content)

            st_md = generate_statement(bundle_dir, public_key=pub, output_format="md")
            self.assertTrue(st_md.success, msg="\n".join(st_md.errors))
            self.assertIn("HUMAN-EDITED DRAFT", st_md.content)
            self.assertIn("Kevin Krom", st_md.content)
            self.assertIn(edited_prose, st_md.content)

            # Tampering with clarified-requirement.json fails closed via digest mismatch
            bundled_clar = bundle_dir / CLARIFIED_REQUIREMENT_FILENAME
            tampered_obj = json.loads(bundled_clar.read_text(encoding="utf-8"))
            tampered_obj["clarified_requirement"] += " (tampered)"
            bundled_clar.write_text(json.dumps(tampered_obj, indent=2), encoding="utf-8")
            tampered_ver = verify_bundle(bundle_dir, public_key=pub)
            self.assertFalse(tampered_ver.valid)
            self.assertTrue(any("digest mismatch" in e for e in tampered_ver.errors))


if __name__ == "__main__":
    unittest.main()
