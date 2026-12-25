"""Stdlib unittest suite for Roadmap #8 (§2.4 & §2.5): reviewer signatures & spec versioning."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from witness.bundle import generate_signing_keypair
from witness.cli import spec_history_command
from witness.confirm import ConfirmationResult
from witness.converge import DraftCritiqueStepResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.lock import (
    list_dependent_re_review_obligations,
    load_locked_spec,
    lock_spec,
    write_locked_spec,
)
from witness.review import (
    compute_response_checksum,
    export_review_packet,
    import_review_packet,
    sign_review_packet,
)
from witness.reviewer_auth import (
    load_reviewer_key_registry,
    sign_reviewer_decision,
    verify_reviewer_signature,
)
from witness.session import SessionStore, advance_session_step, create_session
from witness.statement import render_statement_html, render_statement_markdown
from witness.syntax_gate import SyntaxCheckResult


def _sample_spec(ensures: list[str] | None = None, name: str = "BaseRule") -> DraftSpec:
    return DraftSpec(
        method_name=name,
        parameters=[{"name": "x", "type": "int"}],
        return_name="y",
        return_type="int",
        requires=["x >= 0"],
        ensures=ensures or ["y >= x"],
    )


def _one_finding_round(req, *, round_number=1, on_spec_ready=None, **_kwargs):
    spec = _sample_spec()
    syntax = SyntaxCheckResult(passed=True)
    if on_spec_ready is not None:
        on_spec_ready(round_number, spec, syntax)
    finding = Finding(
        category="A",
        inputs={"x": "5"},
        output="5",
        spec_justification="equal",
        human_concern="Output may equal input.",
        gate_passed=True,
    )
    return DraftCritiqueStepResult(
        status="findings_ready",
        round_number=round_number,
        spec=spec,
        syntax_result=syntax,
        constraint_result=None,
        substantive_findings=[finding],
    )


class TestRoadmap8AuthAndVersioning(unittest.TestCase):
    def test_reviewer_ed25519_and_p256_sign_verify_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_rev_auth_") as tmp:
            tmp_path = Path(tmp)
            payload = {
                "reviewer_id": "alice",
                "role": "legal",
                "packet_sha256": "a" * 64,
                "decisions": [
                    {
                        "session_id": "s1",
                        "round": 1,
                        "spec_hash": "b" * 64,
                        "finding_id": "f1",
                        "verdict": "accept",
                        "note": "Looks correct",
                        "pin": True,
                    }
                ],
            }

            other_priv = tmp_path / "other.pem"
            other_pub = tmp_path / "other.pub.pem"
            generate_signing_keypair(other_priv, other_pub, algorithm="ed25519")

            for alg in ("ed25519", "ecdsa-p256"):
                priv = tmp_path / f"alice_{alg}.pem"
                pub = tmp_path / f"alice_{alg}.pub.pem"
                generate_signing_keypair(priv, pub, algorithm=alg)

                sig = sign_reviewer_decision(payload, priv, reviewer_id="alice")
                self.assertEqual(sig["algorithm"], alg)
                ok, errs = verify_reviewer_signature(payload, sig, pub)
                self.assertTrue(ok, msg=f"{alg}: {errs}")

                # Wrong pinned key rejected
                ok_wrong, _ = verify_reviewer_signature(payload, sig, other_pub)
                self.assertFalse(ok_wrong)

                # Tampered verdict, note, and pin rejected
                for field_name, bad_val in [("verdict", "reject"), ("note", "tampered"), ("pin", False)]:
                    tampered = json.loads(json.dumps(payload))
                    tampered["decisions"][0][field_name] = bad_val
                    ok_t, _ = verify_reviewer_signature(tampered, sig, pub)
                    self.assertFalse(ok_t, msg=f"{alg} allowed tampering {field_name}")

    def test_signed_review_packet_import_enforcement_and_registry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_rev_pkt_") as tmp:
            repo = Path(tmp)
            keys_dir = repo / "keys"
            alice_priv = keys_dir / "alice.pem"
            alice_pub = keys_dir / "alice.pub.pem"
            generate_signing_keypair(alice_priv, alice_pub, algorithm="ed25519")

            reg_path = repo / "reviewers.json"
            reg_path.write_text(json.dumps({"alice": "keys/alice.pub.pem"}), encoding="utf-8")
            registry = load_reviewer_key_registry(reg_path)
            self.assertIn("alice", registry)

            store = SessionStore(repo)
            sess = create_session(store, "Base rule", label="BaseRule")
            advance_session_step(store, sess.id, round_fn=_one_finding_round)

            pkt = export_review_packet(store, target=sess.id)
            pkt["respondent"] = {"id": "alice", "display_name": "Alice", "role": "owner"}
            pkt["sessions"][0]["findings"][0]["verdict"] = "accept"
            pkt["sessions"][0]["findings"][0]["pin"] = True
            pkt["response_sha256"] = compute_response_checksum(pkt)

            # Unsigned packet rejected when require_signed=True
            with self.assertRaisesRegex(ValueError, "missing reviewer_signature"):
                import_review_packet(store, pkt, reviewer_keys=reg_path, require_signed=True)

            # Sign packet and verify strict import succeeds
            signed = sign_review_packet(pkt, alice_priv, reviewer_id="alice")
            # Unknown reviewer in registry rejected
            bad_reg = repo / "empty_reg.json"
            bad_reg.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not present"):
                import_review_packet(store, signed, reviewer_keys=bad_reg, require_signed=True)

            # Tampered signed packet fails closed
            bad_signed = json.loads(json.dumps(signed))
            bad_signed["sessions"][0]["findings"][0]["note"] = "injected"
            with self.assertRaises(ValueError):
                import_review_packet(store, bad_signed, reviewer_keys=reg_path, require_signed=True)

            with patch.dict(os.environ, {"WITNESS_LOG_CONFIRMATIONS": "false"}):
                rep = import_review_packet(store, signed, reviewer_keys=reg_path, require_signed=True)
            self.assertEqual(rep.verified_signatures, 1)
            self.assertEqual(rep.applied_decisions, 1)
            self.assertEqual(rep.errors, [])

    def test_versioned_locked_spec_evolution_history_and_downstream_dependents(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_ver_") as tmp:
            specs_dir = Path(tmp) / "specs"
            conf = ConfirmationResult(all_accepted=True, decisions=[])

            v1 = lock_spec(_sample_spec(["y >= x"]), "v1 req", conf)
            p_base = write_locked_spec(v1, specs_dir=specs_dir)
            loaded1 = load_locked_spec(p_base)
            self.assertEqual(loaded1.spec_version, 1)
            self.assertIsNone(loaded1.previous_spec_hash)
            self.assertEqual(loaded1.history, [])

            # Unchanged rewrite stays v1 (idempotent)
            write_locked_spec(lock_spec(_sample_spec(["y >= x"]), "v1 req", conf), specs_dir=specs_dir)
            self.assertEqual(load_locked_spec(p_base).spec_version, 1)

            # Evolve v1 -> v2 -> v3
            v2 = lock_spec(_sample_spec(["y > x"]), "v2 strict", conf)
            write_locked_spec(v2, specs_dir=specs_dir, change_reason="Tighten to strict inequality")
            loaded2 = load_locked_spec(p_base)
            self.assertEqual(loaded2.spec_version, 2)
            self.assertEqual(loaded2.previous_spec_hash, loaded1.content_hash)
            self.assertEqual(len(loaded2.history), 1)
            self.assertEqual(loaded2.history[0]["superseded_reason"], "Tighten to strict inequality")

            v3 = lock_spec(_sample_spec(["y == x + 1"]), "v3 exact", conf)
            write_locked_spec(v3, specs_dir=specs_dir, change_reason="Pin exact increment")
            loaded3 = load_locked_spec(p_base)
            self.assertEqual(loaded3.spec_version, 3)
            self.assertEqual(loaded3.previous_spec_hash, loaded2.content_hash)
            self.assertEqual(len(loaded3.history), 2)

            # Downstream dependent graph: BaseRule -> MidRule -> TopRule
            mid = lock_spec(_sample_spec(["y >= x"], name="MidRule"), "mid", conf, depends_on=["BaseRule"])
            top = lock_spec(_sample_spec(["y >= x"], name="TopRule"), "top", conf, depends_on=["MidRule"])
            write_locked_spec(mid, specs_dir=specs_dir)
            write_locked_spec(top, specs_dir=specs_dir)

            obligations = list_dependent_re_review_obligations(specs_dir, "BaseRule")
            self.assertEqual([o["method_name"] for o in obligations], ["MidRule", "TopRule"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = spec_history_command(p_base, specs_dir=specs_dir, output_format="json")
            self.assertEqual(rc, 0)
            hist_payload = json.loads(buf.getvalue())
            self.assertEqual(hist_payload["spec_version"], 3)
            self.assertEqual(len(hist_payload["history"]), 2)
            self.assertEqual(
                [d["method_name"] for d in hist_payload["dependents_requiring_review"]],
                ["MidRule", "TopRule"],
            )

    def test_statement_distinguishes_cryptographically_signed_vs_unsigned_reviewers(self) -> None:
        base_ctx = {
            "kind": "bundle",
            "title": "AuthDemo",
            "version": "v1",
            "witness_version": "0.3.0",
            "runtime_label": "JVM 17+",
            "target_path": "./demo",
            "verification_status": "SIGNATURE_VERIFIED",
            "key_colocated": False,
            "proof_certificate_id": "c" * 64,
            "spec_hash": "d" * 64,
            "generated_at": "2026-12-25T00:00:00Z",
            "key_meta": {"algorithm": "Ed25519", "fingerprint": "e" * 64, "hint": "AAAA"},
            "toolchain": {"dafny": "4.11.0", "z3": "4.12.1", "toolchain_hash": "f" * 64},
            "functions": [
                {
                    "name": "BaseRule",
                    "source_file": "base.dfy",
                    "verdict": "VERIFIED",
                    "purity": "pure",
                    "invocation": {"kind": "static", "method": "BaseRule"},
                    "parameters": [],
                    "results": [],
                    "contracts": {"preconditions": [], "postconditions": []},
                    "spec_lock_status": "locked",
                    "spec_version": 2,
                    "previous_spec_hash": "1" * 64,
                    "confirmed_by": "alice",
                    "confirmations": [{"inputs": {"x": 5}, "output": "5", "accepted": True, "human_concern": "ok"}],
                    "reviewer_signatures": [{"reviewer_id": "alice", "key_fingerprint": "abcd1234efgh5678"}],
                }
            ],
            "datatypes": [],
            "attestations": {},
            "triage": None,
            "clarified_requirement": None,
            "artifacts": [],
            "verify_commands": [],
            "predicate_type": "https://witness.obsvra.com/attestation/bundle/v1",
        }
        html_signed = render_statement_html(base_ctx)
        md_signed = render_statement_markdown(base_ctx)
        self.assertIn("SIGNED REVIEWER(S)", html_signed)
        self.assertIn("abcd1234efgh", html_signed)
        self.assertIn("v2", html_signed)
        self.assertIn("CRYPTOGRAPHICALLY SIGNED REVIEWER(S)", md_signed)
        self.assertIn("spec v2", md_signed)

        # Unsigned reviewer metadata keeps honest caveat
        base_ctx["functions"][0]["reviewer_signatures"] = []
        html_unsigned = render_statement_html(base_ctx)
        md_unsigned = render_statement_markdown(base_ctx)
        self.assertIn("not an individual cryptographic signature", html_unsigned)
        self.assertIn("not an individual cryptographic signature", md_unsigned)


if __name__ == "__main__":
    unittest.main()
