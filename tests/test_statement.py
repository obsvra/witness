"""Tests for W-4: Witness Statement generation and confirmation transcript locking."""

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from tests.test_horizontal_build import _resolve_dafny, _resolve_java_tools
from witness.build import build_verified
from witness.bundle import build_jvm_bundle, generate_signing_keypair
from witness.cli import main as cli_main
from witness.confirm import ConfirmationResult, Decision
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.lock import load_locked_spec, lock_spec, write_locked_spec
from witness.statement import generate_statement

_REPO_ROOT = Path(__file__).resolve().parent.parent
_POST_LEDGER_DFY = _REPO_ROOT / "src" / "post_ledger.dfy"
_POST_LEDGER_LOCKED = _REPO_ROOT / "specs" / "PostLedger.locked.json"
_POST_TX_DFY = _REPO_ROOT / "src" / "post_transaction.dfy"
_POST_TX_LOCKED = _REPO_ROOT / "specs" / "PostTransaction.locked.json"


class TestLockedSpecConfirmationTranscript(unittest.TestCase):
    def test_lock_spec_persists_confirmations_and_loads_legacy_files(self):
        spec = DraftSpec(
            method_name="Double",
            parameters=[{"name": "x", "type": "nat"}],
            return_name="y",
            return_type="nat",
            requires=[],
            ensures=["y == 2 * x"],
        )
        finding = Finding(
            inputs={"x": 0},
            output="0",
            human_concern="Doubling zero returns zero.",
            spec_justification="Double(0) == 0 satisfies y == 2 * x",
            category="boundary",
        )
        confirmation = ConfirmationResult(
            all_accepted=True,
            decisions=[Decision(finding=finding, accepted=True, note="Confirmed zero boundary.")],
        )
        with tempfile.TemporaryDirectory(prefix="witness_lock_tx_") as tmp:
            specs_dir = Path(tmp) / "specs"
            locked = lock_spec(
                spec,
                "Double any natural number.",
                confirmation,
                confirmed_by="reviewer@example.com",
            )
            out_path = write_locked_spec(locked, specs_dir=specs_dir)
            loaded = load_locked_spec(out_path)
            self.assertEqual(loaded.confirmed_by, "reviewer@example.com")
            self.assertEqual(len(loaded.confirmations), 1)
            self.assertEqual(loaded.confirmations[0]["inputs"], {"x": 0})
            self.assertEqual(loaded.confirmations[0]["output"], "0")
            self.assertEqual(loaded.confirmations[0]["note"], "Confirmed zero boundary.")
            self.assertTrue(loaded.confirmations[0]["accepted"])

            # Legacy `.locked.json` without `confirmed_by` / `confirmations` still loads cleanly.
            legacy_data = json.loads(out_path.read_text())
            legacy_data.pop("confirmed_by", None)
            legacy_data.pop("confirmations", None)
            legacy_path = specs_dir / "LegacyDouble.locked.json"
            legacy_path.write_text(json.dumps(legacy_data))
            legacy = load_locked_spec(legacy_path)
            self.assertIsNone(legacy.confirmed_by)
            self.assertEqual(legacy.confirmations, [])


class TestWitnessStatement(unittest.TestCase):
    def test_statement_from_signed_bundle_html_md_and_tamper_honesty(self):
        if not _resolve_dafny():
            self.skipTest("Dafny toolchain not available")
        javac_bin, _ = _resolve_java_tools()
        if not javac_bin:
            self.skipTest("JDK 17+ javac not available")

        with tempfile.TemporaryDirectory(prefix="witness_stmt_bundle_") as tmp:
            root = Path(tmp)
            # Mirror `src/` + `specs/` layout so locked-spec audit metadata is embedded.
            proj = root / "project"
            (proj / "src").mkdir(parents=True)
            (proj / "specs").mkdir(parents=True)
            dfy_copy = proj / "src" / "post_ledger.dfy"
            shutil.copy2(_POST_LEDGER_DFY, dfy_copy)
            shutil.copy2(_POST_LEDGER_LOCKED, proj / "specs" / "PostLedger.locked.json")

            priv_pem = root / "key.pem"
            pub_pem = root / "key.pub.pem"
            wrong_priv = root / "wrong.pem"
            wrong_pub = root / "wrong.pub.pem"
            generate_signing_keypair(priv_pem, pub_pem, algorithm="ed25519")
            generate_signing_keypair(wrong_priv, wrong_pub, algorithm="ed25519")

            triage_file = root / "triage.json"
            triage_file.write_text(
                json.dumps(
                    {
                        "format_version": "1",
                        "original_requirement": "Post ledger transitions and persist rows in PostgreSQL.",
                        "verifiable_core": [
                            {
                                "name": "PostLedger",
                                "summary": "Stateful balance update with fee-inclusive -$25 floor",
                                "requirement": "Update balance and txCount cleanly.",
                                "rationale": "Pure value-passing state machine.",
                            }
                        ],
                        "unprovable_requirements": [
                            {
                                "name": "LedgerPersistence",
                                "summary": "Write posted row to PostgreSQL",
                                "boundary_contract": "Commits only when accepted == true.",
                                "rationale": "Database I/O is excluded from pure proof.",
                            }
                        ],
                    }
                )
            )

            bundle_dir = root / "ledger-bundle"
            res = build_jvm_bundle(
                [dfy_copy],
                out_dir=bundle_dir,
                bundle_name="ledger-core",
                bundle_version="0.1.0",
                signing_key=priv_pem,
                triage_path=triage_file,
                require_locked_specs=True,
            )
            self.assertTrue(res.success, res.error)

            # 1. Signed + matching public key -> SIGNATURE_VERIFIED HTML & Markdown
            html_out = bundle_dir / "witness-statement.html"
            st_html = generate_statement(bundle_dir, public_key=pub_pem, output_format="html", out_path=html_out)
            self.assertTrue(st_html.success, st_html.errors)
            self.assertEqual(st_html.verification_status, "SIGNATURE_VERIFIED")
            self.assertTrue(html_out.exists())
            html_text = html_out.read_text()
            self.assertIn("--surface: #eef1ed", html_text)
            self.assertIn("--verified: #0b6375", html_text)
            self.assertIn("<svg", html_text)
            self.assertNotIn("fonts.googleapis.com", html_text)
            self.assertNotIn(str(bundle_dir), html_text)
            self.assertNotIn(str(pub_pem), html_text)
            self.assertIn("VERIFIED · SIGNATURE CONFIRMED", html_text)
            self.assertIn(res.proof_certificate_id, html_text)
            self.assertLess(html_text.index("0. Problem Statement"), html_text.index("1. Proven Core"))
            self.assertIn("Post ledger transitions and persist rows in PostgreSQL.", html_text)
            self.assertIn("Host Shell Obligations (Assumed by Proof)", html_text)
            self.assertIn("prePostLedger", html_text)
            self.assertIn("preInitLedger", html_text)
            self.assertIn("from the Section 0 problem statement", html_text)
            self.assertNotIn("Original System Scope:", html_text)
            self.assertIn("Recorded by bundle signer as confirmed by", html_text)
            self.assertIn("not an individual cryptographic signature", html_text)
            self.assertIn("not an exhaustive test matrix", html_text)
            self.assertIn("PostLedger", html_text)
            self.assertIn("InitLedger", html_text)
            self.assertIn("kevin@obsvra.com", html_text)
            self.assertIn("-3000", html_text)
            self.assertIn("amountCents != 0", html_text)
            self.assertIn("state.balanceCents &gt;= -2500", html_text)
            self.assertIn("LedgerPersistence", html_text)
            self.assertIn("NO_IO: TRUE", html_text)
            self.assertIn('scope="col"', html_text)
            self.assertIn("<caption", html_text)
            self.assertIn("cosign verify-blob-attestation ./code.jar", html_text)

            st_md = generate_statement(bundle_dir, public_key=pub_pem, output_format="md")
            self.assertTrue(st_md.success, st_md.errors)
            self.assertEqual(st_md.verification_status, "SIGNATURE_VERIFIED")
            self.assertNotIn(str(bundle_dir), st_md.content)
            self.assertIn(res.proof_certificate_id, st_md.content)
            self.assertIn("# Witness Verification Statement — ledger-core", st_md.content)
            self.assertLess(st_md.content.index("## 0. Problem Statement"), st_md.content.index("## 1. Proven Core"))
            self.assertIn("Post ledger transitions and persist rows in PostgreSQL.", st_md.content)
            self.assertIn("Host Shell Obligations (Assumed by Proof)", st_md.content)
            self.assertIn("`prePostLedger`", st_md.content)
            self.assertIn("Section 0 problem statement", st_md.content)
            self.assertNotIn("Original Scope:", st_md.content)
            self.assertIn("not an individual cryptographic signature", st_md.content)
            self.assertIn("### `PostLedger` —", st_md.content)
            self.assertIn("`amountCents != 0`", st_md.content)
            self.assertIn("state.balanceCents >= -2500", st_md.content)
            self.assertIn("`LedgerPersistence`", st_md.content)

            # Colocated key inside bundle_dir triggers explicit out-of-band warning.
            colocated_pub = bundle_dir / "colocated.pub.pem"
            shutil.copy2(pub_pem, colocated_pub)
            st_coloc = generate_statement(bundle_dir, public_key=colocated_pub, output_format="html")
            self.assertTrue(st_coloc.success, st_coloc.errors)
            self.assertTrue(any("out-of-band" in w for w in st_coloc.warnings), st_coloc.warnings)
            self.assertIn("Key Trust Notice:", st_coloc.content)

            # 2. Without --public-key -> honest DIGESTS_VERIFIED (never SIGNATURE_VERIFIED)
            st_nokey = generate_statement(bundle_dir, output_format="html")
            self.assertTrue(st_nokey.success, st_nokey.errors)
            self.assertEqual(st_nokey.verification_status, "DIGESTS_VERIFIED")
            self.assertIn("VERIFIED · DIGESTS ONLY", st_nokey.content)

            # 3. Wrong public key -> INVALID and refuses to issue memo
            st_wrong = generate_statement(bundle_dir, public_key=wrong_pub)
            self.assertFalse(st_wrong.success)
            self.assertEqual(st_wrong.verification_status, "INVALID")

            # 4. CLI invocation (`witness statement ...`)
            cli_html = root / "cli-stmt.html"
            rc = cli_main(["statement", str(bundle_dir), "--public-key", str(pub_pem), "--out", str(cli_html)])
            self.assertEqual(rc, 0)
            self.assertTrue(cli_html.exists())

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_md = cli_main(["statement", str(bundle_dir), "--public-key", str(pub_pem), "--format", "md"])
            self.assertEqual(rc_md, 0)
            self.assertIn("VERIFIED · SIGNATURE CONFIRMED", buf.getvalue())

            # 5. Tampered code.jar -> INVALID
            jar_path = bundle_dir / "code.jar"
            jar_bytes = bytearray(jar_path.read_bytes())
            jar_bytes[-1] ^= 0xFF
            jar_path.write_bytes(bytes(jar_bytes))
            st_tamper = generate_statement(bundle_dir, public_key=pub_pem)
            self.assertFalse(st_tamper.success)
            self.assertEqual(st_tamper.verification_status, "INVALID")

    def test_statement_from_build_provenance_attestation(self):
        if not _resolve_dafny():
            self.skipTest("Dafny toolchain not available")

        with tempfile.TemporaryDirectory(prefix="witness_stmt_build_") as tmp:
            root = Path(tmp)
            proj = root / "project"
            (proj / "src").mkdir(parents=True)
            (proj / "specs").mkdir(parents=True)
            dfy_copy = proj / "src" / "post_transaction.dfy"
            shutil.copy2(_POST_TX_DFY, dfy_copy)
            shutil.copy2(_POST_TX_LOCKED, proj / "specs" / "PostTransaction.locked.json")

            priv_pem = root / "ecdsa.pem"
            pub_pem = root / "ecdsa.pub.pem"
            generate_signing_keypair(priv_pem, pub_pem, algorithm="ecdsa-p256")

            out_dir = root / "dist"
            bres = build_verified(dfy_copy, target="py", out_dir=out_dir, signing_key=priv_pem)
            self.assertTrue(bres.success, bres.error)
            assert bres.attestation_path is not None

            st = generate_statement(bres.attestation_path, public_key=pub_pem, output_format="html")
            self.assertTrue(st.success, st.errors)
            self.assertEqual(st.kind, "build_attestation")
            self.assertEqual(st.verification_status, "SIGNATURE_VERIFIED")
            self.assertIn("ECDSA P-256", st.content)
            self.assertIn("PostTransaction", st.content)
            self.assertIn("witness attest-verify", st.content)
            self.assertIn("kevin@obsvra.com", st.content)

            # Tamper built Python file -> statement refuses
            assert bres.wrapper_path is not None
            bres.wrapper_path.write_text("# tampered\n")
            st_bad = generate_statement(bres.attestation_path, public_key=pub_pem)
            self.assertFalse(st_bad.success)
            self.assertEqual(st_bad.verification_status, "INVALID")


if __name__ == "__main__":
    unittest.main()
