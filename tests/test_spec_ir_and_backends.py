"""Tests for Roadmap #7: backend-neutral Spec IR and pluggable prover/synthesis backends.

Pure stdlib `unittest.TestCase` (no pytest dependency) so the suite runs
identically in both `witness-dev` and public `obsvra/witness`.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from witness.backends import (
    BackendCapabilities,
    CandidateCallbackSynthesizer,
    DafnyBackend,
    UnsupportedBuildTargetError,
    VerusBackend,
    WhyMLBackend,
    get_backend,
    get_synthesizer,
    list_backends,
    list_synthesizers,
    register_backend,
    register_synthesizer,
    unregister_backend,
    unregister_synthesizer,
)
from witness.cli import main as cli_main
from witness.confirm import ConfirmationResult
from witness.dafny_runner import resolve_dafny_bin
from witness.draft import DraftSpec
from witness.implement import implement_and_verify
from witness.lock import (
    load_locked_spec,
    lock_spec,
    lower_to_dafny,
    lower_to_verus,
    lower_to_whyml,
    spec_ir_from_locked,
    write_locked_spec,
)
from witness.sanity_gate import check_anti_cheat
from witness.spec_ir import (
    BoolType,
    IRClause,
    IRDatatype,
    IRHelper,
    IRParam,
    IRVariant,
    IntType,
    NamedType,
    NatType,
    RealType,
    SeqType,
    SpecIR,
    StringType,
    TupleType,
    draft_from_spec_ir,
    format_type_dafny,
    format_type_verus,
    format_type_whyml,
    lower_spec_ir_to_dafny,
    lower_spec_ir_to_verus,
    lower_spec_ir_to_whyml,
    parse_ir_type,
    spec_ir_from_draft,
    translate_expr,
)


def _sample_spec_ir() -> SpecIR:
    return SpecIR(
        method_name="ClampNonNeg",
        params=(
            IRParam("value", NatType()),
            IRParam("limit", NatType()),
        ),
        return_name="out",
        return_type=NatType(),
        requires=(IRClause("limit >= 0", kind="requires"),),
        ensures=(
            IRClause("out <= limit && out <= value", kind="ensures"),
            IRClause("value <= limit ==> out == value", kind="ensures"),
            IRClause("value != limit || out == limit", kind="ensures"),
        ),
        source_requirement="Clamp a non-negative integer value at limit.",
    )


def _dafny_available() -> bool:
    try:
        binary = resolve_dafny_bin(None)
        return Path(binary).exists()
    except Exception:
        return False


class SpecIRTypeAndRoundtripTests(unittest.TestCase):
    def test_parse_and_format_types_across_backends(self) -> None:
        self.assertEqual(parse_ir_type("int"), IntType())
        self.assertEqual(parse_ir_type("nat"), NatType())
        self.assertEqual(parse_ir_type("bool"), BoolType())
        self.assertEqual(parse_ir_type("real"), RealType())
        self.assertEqual(parse_ir_type("string"), StringType())
        self.assertEqual(parse_ir_type("seq<int>"), SeqType(IntType()))
        self.assertEqual(parse_ir_type("Seq<nat>"), SeqType(NatType()))
        self.assertEqual(parse_ir_type("Seq.seq int"), SeqType(IntType()))
        self.assertEqual(parse_ir_type("seq<seq<bool>>"), SeqType(SeqType(BoolType())))
        self.assertEqual(parse_ir_type("(int, seq<nat>)"), TupleType((IntType(), SeqType(NatType()))))
        self.assertEqual(parse_ir_type("AccountState"), NamedType("AccountState"))

        nested = SeqType(TupleType((NatType(), StringType())))
        self.assertEqual(format_type_dafny(nested), "seq<(nat, string)>")
        self.assertEqual(format_type_whyml(nested), "Seq.seq ((int, string))")
        self.assertEqual(format_type_verus(nested), "Seq<(nat, Seq<char>)>")

    def test_spec_ir_dict_roundtrip_and_canonical_hash(self) -> None:
        ir = SpecIR(
            method_name="SumPair",
            params=(
                IRParam("xs", SeqType(IntType())),
                IRParam("tag", NamedType("Mode")),
            ),
            return_name="total",
            return_type=IntType(),
            requires=(IRClause("|xs| > 0", kind="requires", label="non-empty"),),
            ensures=(IRClause("total >= 0 <==> xs[0] >= 0", kind="ensures"),),
            datatypes=(
                IRDatatype(
                    name="Mode",
                    variants=(IRVariant("Fast"), IRVariant("Safe", (IRParam("bound", NatType()),))),
                ),
            ),
            helpers=(
                IRHelper(
                    name="IsPositive",
                    params=(IRParam("x", IntType()),),
                    return_type=BoolType(),
                    body_expr="x > 0",
                ),
            ),
            source_requirement="Sum items according to mode.",
        )
        data = ir.to_dict()
        # Must be strictly JSON-serializable.
        reloaded = SpecIR.from_dict(json.loads(json.dumps(data)))
        self.assertEqual(reloaded, ir)
        self.assertEqual(reloaded.content_hash(), ir.content_hash())

        changed = SpecIR.from_dict({**data, "return_name": "res"})
        self.assertNotEqual(changed.content_hash(), ir.content_hash())

    def test_draft_spec_roundtrip_adapter(self) -> None:
        draft = DraftSpec(
            method_name="CapAmount",
            parameters=[{"name": "requested", "type": "nat"}, {"name": "cap", "type": "nat"}],
            return_name="allowed",
            return_type="nat",
            requires=["cap >= 0"],
            ensures=["allowed <= cap", "allowed <= requested"],
            helper_functions=[{"name": "Id", "dafny_code": "function Id(x: int): int { x }"}],
            datatypes=[{"name": "Flag", "dafny_code": "datatype Flag = On | Off"}],
        )
        ir = spec_ir_from_draft(draft, requirement="Cap requested amount.")
        projected = draft_from_spec_ir(ir, target_backend="dafny")
        self.assertEqual(projected.method_name, draft.method_name)
        self.assertEqual(projected.parameters, draft.parameters)
        self.assertEqual(projected.return_name, draft.return_name)
        self.assertEqual(projected.return_type, draft.return_type)
        self.assertEqual(projected.requires, draft.requires)
        self.assertEqual(projected.ensures, draft.ensures)
        self.assertEqual(projected.helper_functions, draft.helper_functions)
        self.assertEqual(projected.datatypes, draft.datatypes)

    def test_translate_expr_operators_and_string_preservation(self) -> None:
        expr = 'a == b && c != d || (e ==> f) && (g <==> h) && |xs| > 0 && label == "a == b && c != d"'
        whyml = translate_expr(expr, "whyml", return_name="out")
        self.assertIn("a = b /\\ c <> d \\/ (e -> f) /\\ (g <-> h) /\\ (Seq.length xs) > 0", whyml)
        self.assertIn('label = "a == b && c != d"', whyml)

        # Ensure <= and >= stay intact.
        self.assertEqual(translate_expr("out <= limit && out >= 0", "whyml", return_name="out"), "result <= limit /\\ result >= 0")

        # Verus keeps native operators and maps |xs| -> xs.len().
        self.assertEqual(translate_expr("|xs| > 0 && a ==> b", "verus"), "xs.len() > 0 && a ==> b")


class SpecIRLoweringAndLockTests(unittest.TestCase):
    def test_lower_to_dafny_whyml_and_verus(self) -> None:
        ir = _sample_spec_ir()

        dfy = lower_spec_ir_to_dafny(ir)
        self.assertIn("method ClampNonNeg(value: nat, limit: nat) returns (out: nat)", dfy)
        self.assertIn("requires limit >= 0", dfy)
        self.assertIn("ensures out <= limit && out <= value", dfy)
        self.assertEqual(lower_to_dafny(ir), dfy)

        mlw = lower_spec_ir_to_whyml(ir)
        self.assertIn("module ClampNonNeg", mlw)
        self.assertIn("let function ClampNonNeg (value: int) (limit: int) : int", mlw)
        self.assertIn("requires { value >= 0 }", mlw)
        self.assertIn("requires { limit >= 0 }", mlw)
        self.assertIn("ensures  { result >= 0 }", mlw)
        self.assertIn("ensures  { result <= limit /\\ result <= value }", mlw)
        self.assertIn("ensures  { value <= limit -> result = value }", mlw)
        self.assertIn("ensures  { value <> limit \\/ result = limit }", mlw)
        self.assertEqual(lower_to_whyml(ir), mlw)

        verus = lower_spec_ir_to_verus(ir)
        self.assertIn("use vstd::prelude::*;", verus)
        self.assertIn("verus! {", verus)
        self.assertIn("pub fn clamp_non_neg(value: nat, limit: nat) -> (out: nat)", verus)
        self.assertIn("requires", verus)
        self.assertIn("ensures", verus)
        self.assertIn("unimplemented!()", verus)
        self.assertEqual(lower_to_verus(ir), verus)

    def test_locked_spec_persists_spec_ir_and_handles_legacy_lockfiles(self) -> None:
        draft = draft_from_spec_ir(_sample_spec_ir(), target_backend="dafny")
        locked = lock_spec(
            draft,
            requirement="Clamp a non-negative integer value at limit.",
            confirmation=ConfirmationResult(decisions=[], all_accepted=True),
            backend="dafny",
        )
        self.assertIsNotNone(locked.spec_ir)
        self.assertEqual(SpecIR.from_dict(locked.spec_ir).method_name, "ClampNonNeg")

        with tempfile.TemporaryDirectory() as tmp:
            specs_dir = Path(tmp) / "specs"
            out_path = write_locked_spec(locked, specs_dir=specs_dir)
            reloaded = load_locked_spec(out_path)
            self.assertEqual(reloaded.spec_ir, locked.spec_ir)
            ir = spec_ir_from_locked(reloaded)
            self.assertIsNotNone(ir)
            assert ir is not None
            self.assertEqual(ir.method_name, "ClampNonNeg")

            # Legacy lockfile without `spec_ir` still resolves via draft_spec fallback.
            raw = json.loads(out_path.read_text(encoding="utf-8"))
            raw.pop("spec_ir", None)
            out_path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
            legacy = load_locked_spec(out_path)
            self.assertIsNone(legacy.spec_ir)
            fallback_ir = spec_ir_from_locked(legacy)
            self.assertIsNotNone(fallback_ir)
            assert fallback_ir is not None
            self.assertEqual(fallback_ir.method_name, "ClampNonNeg")


class BackendTrustGatesAndSynthesisTests(unittest.TestCase):
    def test_registry_defaults_and_staggered_targets(self) -> None:
        names = [b.capabilities().name for b in list_backends()]
        self.assertIn("dafny", names)
        self.assertIn("whyml", names)
        self.assertIn("verus", names)
        self.assertEqual(get_backend("dafny").capabilities().status, "primary")
        self.assertEqual(
            set(get_backend("dafny").capabilities().supported_build_targets),
            {"py", "js", "ts", "go", "cs", "rs", "java"},
        )
        self.assertEqual(get_backend("whyml").capabilities().status, "parked")
        self.assertEqual(get_backend("whyml").capabilities().supported_build_targets, ())
        self.assertEqual(get_backend("verus").capabilities().status, "experimental")
        self.assertEqual(get_backend("verus").capabilities().supported_build_targets, ("rs",))
        self.assertIn("default", [s.name for s in list_synthesizers()])

    def test_whyml_backend_enforces_anti_cheat_and_fail_closed(self) -> None:
        backend = WhyMLBackend(why3_bin="definitely-missing-why3-binary-xyz")
        for bad_snippet in (
            "module M\n  let function f (x: int) : int = assume { x > 0 }; x\nend\n",
            "module M\n  axiom bad : forall x: int. x > 0\nend\n",
            "module M\n  let function f (x: int) : int = admit\nend\n",
            "module M\n  let function f (x: int) : int requires { false } = x\nend\n",
        ):
            res = backend.verify_source(bad_snippet)
            self.assertFalse(res.passed)
            self.assertFalse(res.trust_gates_passed)
            self.assertEqual(res.exit_code, 1)

        clean_mlw = lower_spec_ir_to_whyml(_sample_spec_ir())
        missing_bin = backend.verify_source(clean_mlw)
        self.assertFalse(missing_bin.passed)
        self.assertTrue(missing_bin.trust_gates_passed)
        self.assertEqual(missing_bin.verdict, "ERROR")
        self.assertEqual(missing_bin.exit_code, 3)

        with self.assertRaises(UnsupportedBuildTargetError):
            backend.build_target("dummy.mlw", target="py", out_dir="out")

    def test_verus_backend_enforces_anti_cheat_and_fail_closed(self) -> None:
        backend = VerusBackend(verus_bin="/nonexistent/verus")
        for bad_snippet in (
            "verus! { fn f() { assume(false); } }",
            "verus! { fn f() { admit(); } }",
            "verus! { #[verifier::external_body] fn f() {} }",
            "verus! { #[verifier::external] fn f() {} }",
            "verus! { #[verifier::axiom] proof fn f() {} }",
            "verus! { fn f() requires false {} }",
        ):
            res = backend.verify_source(bad_snippet)
            self.assertFalse(res.passed)
            self.assertFalse(res.trust_gates_passed)
            self.assertEqual(res.exit_code, 1)

        clean_verus = lower_spec_ir_to_verus(_sample_spec_ir())
        missing_bin = backend.verify_source(clean_verus)
        self.assertFalse(missing_bin.passed)
        self.assertTrue(missing_bin.trust_gates_passed)
        self.assertEqual(missing_bin.verdict, "ERROR")
        self.assertEqual(missing_bin.exit_code, 3)

        with self.assertRaises(UnsupportedBuildTargetError):
            backend.build_target("dummy.rs", target="py", out_dir="out")

        with self.assertRaises(ValueError):
            check_anti_cheat("fn f() {}", backend="unknown_backend")

    def test_dafny_backend_trust_gates_drift_and_synthesis_seam(self) -> None:
        if not _dafny_available():
            self.skipTest("Dafny binary not installed")

        backend = DafnyBackend()
        ir = SpecIR(
            method_name="DoublePos",
            params=(IRParam("x", NatType()),),
            return_name="res",
            return_type=NatType(),
            requires=(IRClause("x >= 0", kind="requires"),),
            ensures=(IRClause("res == x + x", kind="ensures"),),
        )
        draft = draft_from_spec_ir(ir)
        locked = lock_spec(
            draft,
            requirement="Double a non-negative integer.",
            confirmation=ConfirmationResult(decisions=[], all_accepted=True),
            backend="dafny",
        )

        # Valid implementation passes §0 trust gates and verifies.
        valid_dfy = (
            "method DoublePos(x: nat) returns (res: nat)\n"
            "  requires x >= 0\n"
            "  ensures res == x + x\n"
            "{\n"
            "  res := x + x;\n"
            "}\n"
        )
        ok_res = backend.verify_source(valid_dfy, locked_spec=locked)
        self.assertTrue(ok_res.passed, ok_res.raw_output)
        self.assertEqual(ok_res.verdict, "VERIFIED")
        self.assertTrue(ok_res.trust_gates_passed)

        # Cheating implementation is rejected by §0 anti-cheat gate.
        cheat_dfy = (
            "method DoublePos(x: nat) returns (res: nat)\n"
            "  requires x >= 0\n"
            "  ensures res == x + x\n"
            "{\n"
            "  assume false;\n"
            "  res := 0;\n"
            "}\n"
        )
        cheat_res = backend.verify_source(cheat_dfy, locked_spec=locked)
        self.assertFalse(cheat_res.passed)
        self.assertFalse(cheat_res.trust_gates_passed)

        # Contract drift fails closed with SPEC_DRIFT exit 4.
        drifted_dfy = (
            "method DoublePos(x: nat) returns (res: nat)\n"
            "  requires x >= 0\n"
            "  ensures res >= x\n"
            "{\n"
            "  res := x;\n"
            "}\n"
        )
        drift_res = backend.verify_source(drifted_dfy, locked_spec=locked)
        self.assertFalse(drift_res.passed)
        self.assertEqual(drift_res.verdict, "SPEC_DRIFT")
        self.assertEqual(drift_res.exit_code, 4)

        # Unsupported build target raises explicitly.
        with self.assertRaises(UnsupportedBuildTargetError):
            backend.build_target("dummy.dfy", target="cobol", out_dir="out")

        # Pluggable synthesizer rejects cheating attempt 1, feeds error back, passes attempt 2.
        seen_errors: list[str | None] = []

        def _propose(_ir: SpecIR, attempt: int, _prev_src: str | None, prev_err: str | None) -> str:
            seen_errors.append(prev_err)
            return cheat_dfy if attempt == 1 else valid_dfy

        synth = CandidateCallbackSynthesizer(_propose, name="test-synth", supported_backends=("dafny",))
        register_synthesizer(synth)
        try:
            self.assertIs(get_synthesizer("test-synth"), synth)
            impl_res = implement_and_verify(draft, max_attempts=3, synthesizer="test-synth")
            self.assertTrue(impl_res.success, impl_res.last_error)
            self.assertEqual(impl_res.attempts, 2)
            self.assertIsNone(seen_errors[0])
            self.assertIn("assume", (seen_errors[1] or "").lower())
        finally:
            unregister_synthesizer("test-synth")

    def test_custom_backend_registration_and_cli_backends_json(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["backends", "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        backend_names = [b["name"] for b in payload["backends"]]
        synth_names = [s["name"] for s in payload["synthesizers"]]
        self.assertIn("dafny", backend_names)
        self.assertIn("whyml", backend_names)
        self.assertIn("verus", backend_names)
        self.assertIn("default", synth_names)

        # Verify unregister/register roundtrip does not mutate default set.
        class _DummyBackend(VerusBackend):
            def capabilities(self) -> BackendCapabilities:
                return BackendCapabilities(
                    name="dummy-test-backend",
                    status="experimental",
                    supported_build_targets=(),
                    supports_symbolic_critique=False,
                    supports_proof_synthesis=False,
                    supports_audit_command=False,
                )

        dummy = _DummyBackend()
        register_backend(dummy)
        try:
            self.assertIs(get_backend("dummy-test-backend"), dummy)
        finally:
            unregister_backend("dummy-test-backend")


if __name__ == "__main__":
    unittest.main()
