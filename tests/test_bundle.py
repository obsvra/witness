"""End-to-end tests for Witness Verified JVM Bundle v1 (`witness bundle`).

Covers:
  - Ed25519 keygen, signing, verification, and tamper detection
  - Pure-Python JVMS constant-pool bytecode purity scanner (catching file/net/thread/random/clock violations)
  - Multi-function JVM bundle compilation (`SplitPayment`, `TransitionOrder`,
    `SwapPairSeq`, `SafeDivide`, `PostTransaction`) + optional `triage.json`
  - Refusal of cheating (`assume false`) and failing proofs
  - Live JDK 17+ consumer interop test using ONLY stdlib `Signature.getInstance("Ed25519")`,
    `URLClassLoader`, and reflection driven strictly by `witness-manifest.json`
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

try:
    import jsonschema as _jsonschema
except ImportError:  # pragma: no cover - optional dev dependency; stdlib validator always runs
    _jsonschema = None

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DOTNET_MANIFEST_SCHEMA_PATH = _REPO_ROOT / "schemas" / "witness-dotnet-manifest.v1.schema.json"
_BUILD_ATTESTATION_SCHEMA_PATH = _REPO_ROOT / "schemas" / "witness-build-attestation.v1.schema.json"


def _resolve_dotnet_bin() -> str | None:
    cand = shutil.which("dotnet")
    if cand:
        return cand
    for fallback in ("/opt/homebrew/bin/dotnet", "/usr/local/share/dotnet/dotnet", "/usr/bin/dotnet"):
        if Path(fallback).exists():
            return fallback
    return None


def _detect_consumer_dotnet_tfm(dotnet_bin: str) -> str:
    proc = subprocess.run([dotnet_bin, "--version"], capture_output=True, text=True)
    if proc.returncode == 0:
        major = proc.stdout.strip().split(".")[0]
        if major.isdigit():
            return f"net{major}.0"
    return "net8.0"
_MANIFEST_SCHEMA_PATH = _REPO_ROOT / "schemas" / "witness-manifest.v1.schema.json"
_TRIAGE_SCHEMA_PATH = _REPO_ROOT / "schemas" / "triage.v1.schema.json"


def _matches_json_type(val: object, jtype: str) -> bool:
    if jtype == "object":
        return isinstance(val, dict)
    if jtype == "array":
        return isinstance(val, list)
    if jtype == "string":
        return isinstance(val, str)
    if jtype == "boolean":
        return isinstance(val, bool)
    if jtype == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if jtype == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if jtype == "null":
        return val is None
    raise ValueError(f"Unsupported JSON type {jtype!r}")


def _validate_stdlib(
    instance: object,
    schema: dict,
    *,
    root: dict | None = None,
    path: str = "$",
) -> None:
    root_schema = root or schema
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/"):
            raise AssertionError(f"{path}: external $ref unsupported in stdlib check: {ref}")
        target = root_schema
        for part in ref[2:].split("/"):
            target = target[part]
        _validate_stdlib(instance, target, root=root_schema, path=path)
        return

    if "anyOf" in schema:
        errs: list[str] = []
        for sub in schema["anyOf"]:
            try:
                _validate_stdlib(instance, sub, root=root_schema, path=path)
                return
            except AssertionError as exc:
                errs.append(str(exc))
        raise AssertionError(f"{path}: failed anyOf: {errs}")

    if "const" in schema and instance != schema["const"]:
        raise AssertionError(f"{path}: expected const {schema['const']!r}, got {instance!r}")

    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_matches_json_type(instance, t) for t in allowed):
            raise AssertionError(f"{path}: expected type {allowed}, got {type(instance).__name__}")

    if "enum" in schema and instance not in schema["enum"]:
        raise AssertionError(f"{path}: {instance!r} not in enum {schema['enum']}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            raise AssertionError(f"{path}: string length {len(instance)} < {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            raise AssertionError(f"{path}: {instance!r} does not match pattern {schema['pattern']!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            raise AssertionError(f"{path}: {instance} < minimum {schema['minimum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            raise AssertionError(f"{path}: array len {len(instance)} < minItems {schema['minItems']}")
        if schema.get("uniqueItems") and len(set(json.dumps(x, sort_keys=True) for x in instance)) != len(instance):
            raise AssertionError(f"{path}: duplicate items violate uniqueItems")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(instance):
                _validate_stdlib(item, item_schema, root=root_schema, path=f"{path}[{idx}]")

    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                raise AssertionError(f"{path}: missing required key {req!r}")
        props = schema.get("properties", {})
        for key, prop_schema in props.items():
            if key in instance:
                _validate_stdlib(instance[key], prop_schema, root=root_schema, path=f"{path}.{key}")
        if "if" in schema and "then" in schema:
            try:
                _validate_stdlib(instance, schema["if"], root=root_schema, path=path)
                cond_matched = True
            except AssertionError:
                cond_matched = False
            if cond_matched:
                _validate_stdlib(instance, schema["then"], root=root_schema, path=path)


def _assert_valid_schema_doc(instance: object, schema: dict) -> None:
    _validate_stdlib(instance, schema)
    if _jsonschema is not None:
        _jsonschema.Draft202012Validator.check_schema(schema)
        _jsonschema.validate(instance=instance, schema=schema)

from tests.test_horizontal_build import (
    BUGGY_DFY,
    CHEATING_DFY,
    ENUM_DFY,
    RECORD_SEQ_DFY,
    SPLIT_PAYMENT_DFY,
    TAGGED_SUM_DFY,
    _resolve_dafny,
    _resolve_java_tools,
)

NAMED_POST_TRANSACTION_DFY = """\
method PostTransaction(balanceCents: int, transactionCents: int) returns (accepted: bool, newBalance: int)
  ensures transactionCents >= 0 ==> accepted && newBalance == balanceCents + transactionCents
  ensures transactionCents < 0 && balanceCents + transactionCents < -1500 ==> !accepted && newBalance == balanceCents
  ensures transactionCents < 0 && balanceCents + transactionCents >= -1500 && balanceCents + transactionCents < -1000 ==> accepted && newBalance == balanceCents + transactionCents - 1000
  ensures transactionCents < 0 && balanceCents + transactionCents >= -1000 ==> accepted && newBalance == balanceCents + transactionCents
  ensures balanceCents >= -2500 ==> newBalance >= -2500
{
  if transactionCents >= 0 {
    accepted := true;
    newBalance := balanceCents + transactionCents;
  } else {
    var candidate := balanceCents + transactionCents;
    if candidate < -1500 {
      accepted := false;
      newBalance := balanceCents;
    } else if candidate < -1000 {
      accepted := true;
      newBalance := candidate - 1000;
    } else {
      accepted := true;
      newBalance := candidate;
    }
  }
}
"""
from witness.build import build_verified, parse_primary_signature
from witness.bundle import (
    BUNDLE_FORMAT_VERSION,
    DSSE_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    SIGSTORE_BUNDLE_MEDIA_TYPE,
    WITNESS_BUILD_PREDICATE_TYPE,
    WITNESS_PREDICATE_TYPE,
    _build_checkers_for_method,
    _parse_method_details,
    _resolve_dotnet_bin as _bundle_resolve_dotnet,
    _verify_checkers_encode_contracts,
    _verify_jar_contract_methods,
    build_dotnet_bundle,
    build_jvm_bundle,
    generate_signing_keypair,
    scan_dotnet_assembly,
    scan_jar_bytecode,
    verify_build_attestation,
    verify_bundle,
    verify_jvm_bundle,
)
from witness.triage import CoreComponent, ShellBoundary, TriageResult, triage_result_to_dict


def _make_minimal_class_with_ref(owner: str, member: str, desc: str = "()V") -> bytes:
    """Synthesize a tiny valid Java ClassFile whose constant pool references `(owner, member)`."""
    utf8s = [
        "Dummy",
        "java/lang/Object",
        owner,
        member,
        desc,
    ]
    # CP layout:
    # 1..5: Utf8 entries
    # 6: Class(#1 = Dummy)
    # 7: Class(#2 = Object)
    # 8: Class(#3 = owner)
    # 9: NameAndType(#4, #5)
    # 10: Methodref(#8, #9)
    cp_parts: list[bytes] = []
    for s in utf8s:
        b = s.encode("utf-8")
        cp_parts.append(b"\x01" + struct.pack(">H", len(b)) + b)
    cp_parts.append(b"\x07" + struct.pack(">H", 1))
    cp_parts.append(b"\x07" + struct.pack(">H", 2))
    cp_parts.append(b"\x07" + struct.pack(">H", 3))
    cp_parts.append(b"\x0c" + struct.pack(">HH", 4, 5))
    cp_parts.append(b"\x0a" + struct.pack(">HH", 8, 9))

    header = struct.pack(">IHHH", 0xCAFEBABE, 0, 61, 11)
    tail = struct.pack(">HHHH", 0x0021, 6, 7, 0) + struct.pack(">HHH", 0, 0, 0)
    return header + b"".join(cp_parts) + tail


POST_LEDGER_DFY = _REPO_ROOT / "src" / "post_ledger.dfy"


class TestStatePassingSchema(unittest.TestCase):
    def test_state_passing_schema_allows_shared_state_type_and_enforces_required_fields(self) -> None:
        jvm_schema = json.loads(_MANIFEST_SCHEMA_PATH.read_text())
        dotnet_schema = json.loads(_DOTNET_MANIFEST_SCHEMA_PATH.read_text())

        def _make_fn(name: str, is_jvm: bool) -> dict:
            key = "class" if is_jvm else "type"
            tkey = "java_type" if is_jvm else "clr_type"
            rkey = "java_return_type" if is_jvm else "clr_return_type"
            pkg = "witness.bundle.post_ledger" if is_jvm else "Witness.Bundle.PostLedger"
            state_type = f"{pkg}.LedgerState"
            return {
                "name": name,
                "source_file": "post_ledger.dfy",
                "verdict": "VERIFIED",
                "purity": "stateful",
                "invocation": {
                    "kind": "state_passing",
                    key: f"{pkg}.__default",
                    "method": name,
                    "state_type": state_type,
                    "state_parameter": "state",
                    "state_result": "nextState",
                    "initializer": {
                        key: f"{pkg}.__default",
                        "method": "InitLedger",
                        "parameters": [
                            {
                                "name": "openingCents",
                                "witness_type": "int",
                                tkey: "java.math.BigInteger" if is_jvm else "System.Numerics.BigInteger",
                                "range": {"min": 0, "max": None},
                            }
                        ],
                        "pre_check_method": "preInitLedger",
                        "post_check_method": "postInitLedger",
                    },
                },
                "numeric_semantics": "BigInteger",
                "parameters": [
                    {"name": "state", "witness_type": "LedgerState", tkey: state_type, "range": None},
                ],
                "results": [
                    {"name": "nextState", "witness_type": "LedgerState", tkey: state_type, "range": None},
                ],
                "return_shape": "single",
                rkey: state_type,
                "contracts": {
                    "pre_check_method": f"pre{name}",
                    "post_check_method": f"post{name}",
                    "preconditions": [],
                    "postconditions": [],
                },
                "spec_lock_status": "locked",
                "locked_spec_hash": "a" * 64,
                "spec_hash": "a" * 64,
                "impl_hash": "b" * 64,
            }

        # Multiple functions sharing the exact same state_type must both validate.
        for schema, is_jvm in ((jvm_schema, True), (dotnet_schema, False)):
            base = {
                "format_version": "1",
                "bundle_name": "shared-state",
                "bundle_version": "0.1.0",
                "witness_version": "0.2.0",
                "toolchain": (
                    {"dafny": "4.11.0", "z3": "4.12.1", "toolchain_hash": "0" * 64, "java_release": 17}
                    if is_jvm
                    else {"dafny": "4.11.0", "z3": "4.12.1", "toolchain_hash": "0" * 64, "dotnet_tfm": "net8.0"}
                ),
                ("code_jar" if is_jvm else "code_dll"): {
                    "filename": "code.jar" if is_jvm else "code.dll",
                    "sha256": "c" * 64,
                    "size_bytes": 100,
                    "dependencies": [],
                    "bundled_runtime": (
                        {"package": "dafny", "class_count": 10}
                        if is_jvm
                        else {"namespaces": ["Dafny", "_System"], "type_count": 10}
                    ),
                },
                "exports": ["Deposit", "Withdraw"],
                "spec_hash": "d" * 64,
                "proof_certificate_id": "e" * 64,
                "triage_file": None,
                "attestations": (
                    {
                        "no_io": True,
                        "no_clock": True,
                        "no_threads": True,
                        "no_random": True,
                        "verified_by": "scan",
                        "scanned_classes": 12,
                        "violations": [],
                    }
                    if is_jvm
                    else {
                        "no_io": True,
                        "no_clock": True,
                        "no_threads": True,
                        "no_random": True,
                        "verified_by": "scan",
                        "scanned_types": 12,
                        "violations": [],
                    }
                ),
                "datatypes": [],
                "functions": [_make_fn("Deposit", is_jvm), _make_fn("Withdraw", is_jvm)],
            }
            if not is_jvm:
                base["runtime"] = "dotnet"
            _assert_valid_schema_doc(base, schema)

            # Removing initializer from a state_passing invocation must fail schema validation.
            broken = copy.deepcopy(base)
            del broken["functions"][0]["invocation"]["initializer"]
            with self.assertRaises(Exception):
                _assert_valid_schema_doc(broken, schema)


class TestBundleScannerAndTriage(unittest.TestCase):
    def test_bytecode_scanner_catches_forbidden_io_clock_thread_random(self) -> None:
        cases = [
            ("java/io/File", "<init>", "no_io"),
            ("java/lang/System", "currentTimeMillis", "no_clock"),
            ("java/lang/Thread", "start", "no_threads"),
            ("java/util/Random", "nextInt", "no_random"),
        ]
        with tempfile.TemporaryDirectory(prefix="witness_scan_") as tmp:
            for owner, member, expected_flag in cases:
                jar_path = Path(tmp) / f"{expected_flag}.jar"
                cls_bytes = _make_minimal_class_with_ref(owner, member)
                with zipfile.ZipFile(jar_path, "w") as zf:
                    zf.writestr("witness/bundle/evil/Dummy.class", cls_bytes)
                res = scan_jar_bytecode(jar_path)
                self.assertFalse(res[expected_flag], msg=f"Failed to flag {owner}.{member}: {res}")
                self.assertTrue(res["violations"])

    def test_triage_result_to_dict_preserves_unprovable_shell(self) -> None:
        triage = TriageResult(
            original_requirement="Charge card and notify webhook",
            verifiable_core=[
                CoreComponent("FeeCalc", "Compute fee", "Compute 3% fee", "Pure math"),
            ],
            effectful_shell=[
                ShellBoundary("Webhook", "POST receipt", "Called with verified fee", "Network I/O"),
            ],
        )
        obj = triage_result_to_dict(triage)
        self.assertEqual(obj["format_version"], "1")
        self.assertEqual(len(obj["verifiable_core"]), 1)
        self.assertEqual(obj["unprovable_requirements"][0]["name"], "Webhook")

        triage_schema = json.loads(_TRIAGE_SCHEMA_PATH.read_text())
        manifest_schema = json.loads(_MANIFEST_SCHEMA_PATH.read_text())
        if _jsonschema is not None:
            _jsonschema.Draft202012Validator.check_schema(manifest_schema)
            _jsonschema.Draft202012Validator.check_schema(triage_schema)
        _assert_valid_schema_doc(obj, triage_schema)

        # Forward-compatibility: additive unknown fields must pass v1 schema validation.
        extended = copy.deepcopy(obj)
        extended["x_custom_consumer_note"] = "allowed"
        _assert_valid_schema_doc(extended, triage_schema)

        # Negative check: wrong format_version must fail schema validation.
        bad = copy.deepcopy(obj)
        bad["format_version"] = "2"
        with self.assertRaises(Exception):
            _assert_valid_schema_doc(bad, triage_schema)


@unittest.skipUnless(
    _resolve_dafny() is not None and _resolve_java_tools() is not None,
    "Requires Dafny toolchain and javac/java",
)
class TestLiveJvmBundleEndToEnd(unittest.TestCase):
    def test_signed_bundle_manifest_determinism_tamper_and_pure_java_loader(self) -> None:
        tools = _resolve_java_tools()
        assert tools is not None
        javac_bin, java_bin = tools

        with tempfile.TemporaryDirectory(prefix="witness_jvm_bundle_") as tmp:
            tmp_path = Path(tmp)
            enum_dfy = tmp_path / "transition_order.dfy"
            enum_dfy.write_text(ENUM_DFY)
            rec_dfy = tmp_path / "swap_pair_seq.dfy"
            rec_dfy.write_text(RECORD_SEQ_DFY)
            sum_dfy = tmp_path / "safe_divide.dfy"
            sum_dfy.write_text(TAGGED_SUM_DFY)
            tup_dfy = tmp_path / "post_transaction.dfy"
            tup_dfy.write_text(NAMED_POST_TRANSACTION_DFY)

            priv_pem = tmp_path / "signing.pem"
            pub_pem = tmp_path / "signing.pub.pem"
            generate_signing_keypair(priv_pem, pub_pem)

            triage_json = tmp_path / "triage.json"
            triage_json.write_text(
                json.dumps(
                    {
                        "format_version": "1",
                        "original_requirement": "Process payment and persist ledger",
                        "verifiable_core": [
                            {"name": "SplitPayment", "summary": "Split", "requirement": "", "rationale": "Pure"},
                            {"name": "TransitionOrder", "summary": "Order", "requirement": "", "rationale": "Pure"},
                            {"name": "SwapPairSeq", "summary": "Pair", "requirement": "", "rationale": "Pure"},
                            {"name": "SafeDivide", "summary": "Div", "requirement": "", "rationale": "Pure"},
                            {"name": "PostTransaction", "summary": "Tx", "requirement": "", "rationale": "Pure"},
                            {"name": "PostLedger", "summary": "Ledger", "requirement": "", "rationale": "Pure"},
                        ],
                        "unprovable_requirements": [
                            {
                                "name": "LedgerDB",
                                "summary": "Persist approved transaction",
                                "boundary_contract": "Reads PostTransactionResult",
                                "rationale": "External database I/O",
                            }
                        ],
                    }
                )
            )

            inputs = [SPLIT_PAYMENT_DFY, enum_dfy, rec_dfy, sum_dfy, tup_dfy, POST_LEDGER_DFY]
            bundle_dir_1 = tmp_path / "bundle_1"
            r1 = build_jvm_bundle(
                inputs,
                out_dir=bundle_dir_1,
                bundle_name="payments-core",
                bundle_version="0.1.0",
                signing_key=priv_pem,
                triage_path=triage_json,
            )
            self.assertTrue(r1.success, msg=r1.error)
            assert r1.code_jar_path and r1.manifest_path and r1.sig_path and r1.triage_path

            # Second build produces byte-identical code.jar SHA-256.
            bundle_dir_2 = tmp_path / "bundle_2"
            r2 = build_jvm_bundle(
                inputs,
                out_dir=bundle_dir_2,
                bundle_name="payments-core",
                bundle_version="0.1.0",
                signing_key=priv_pem,
            )
            self.assertTrue(r2.success, msg=r2.error)
            self.assertEqual(r1.code_jar_sha256, r2.code_jar_sha256)

            # Verify valid bundle with pinned public key.
            ver = verify_jvm_bundle(bundle_dir_1, public_key=pub_pem)
            self.assertTrue(ver.valid, msg=ver.errors)
            assert ver.manifest is not None

            # Validate live manifest & triage against published Draft 2020-12 schemas.
            manifest_schema = json.loads(_MANIFEST_SCHEMA_PATH.read_text())
            triage_schema = json.loads(_TRIAGE_SCHEMA_PATH.read_text())
            _assert_valid_schema_doc(ver.manifest, manifest_schema)
            _assert_valid_schema_doc(json.loads(r1.triage_path.read_text()), triage_schema)

            extended_manifest = copy.deepcopy(ver.manifest)
            extended_manifest["x_custom"] = 123
            _assert_valid_schema_doc(extended_manifest, manifest_schema)

            bad_manifest = copy.deepcopy(ver.manifest)
            bad_manifest["functions"][0]["verdict"] = "UNKNOWN"
            with self.assertRaises(Exception):
                _assert_valid_schema_doc(bad_manifest, manifest_schema)

            self.assertEqual(ver.manifest["format_version"], BUNDLE_FORMAT_VERSION)
            self.assertEqual(
                ver.manifest["exports"],
                ["SplitPayment", "TransitionOrder", "SwapPairSeq", "SafeDivide", "PostTransaction", "PostLedger"],
            )
            self.assertEqual(ver.manifest["code_jar"]["dependencies"], [])
            self.assertEqual(ver.manifest["code_jar"]["bundled_runtime"]["package"], "dafny")
            self.assertGreater(ver.manifest["code_jar"]["bundled_runtime"]["class_count"], 50)
            self.assertEqual(ver.manifest["attestations"]["no_io"], True)
            self.assertEqual(ver.manifest["attestations"]["no_clock"], True)
            self.assertEqual(ver.manifest["attestations"]["no_threads"], True)
            self.assertEqual(ver.manifest["attestations"]["no_random"], True)

            # Inspect Sigstore Bundle v0.3 structure & in-toto subjects.
            import base64
            sig_obj = json.loads(r1.sig_path.read_text())
            self.assertEqual(sig_obj["mediaType"], SIGSTORE_BUNDLE_MEDIA_TYPE)
            self.assertEqual(sig_obj["dsseEnvelope"]["payloadType"], DSSE_PAYLOAD_TYPE)
            stmt = json.loads(base64.b64decode(sig_obj["dsseEnvelope"]["payload"]).decode("utf-8"))
            self.assertEqual(stmt["_type"], IN_TOTO_STATEMENT_TYPE)
            self.assertEqual(stmt["predicateType"], WITNESS_PREDICATE_TYPE)
            subj_names = {s["name"]: s["digest"]["sha256"] for s in stmt["subject"]}
            self.assertIn("code.jar", subj_names)
            self.assertIn("witness-manifest.json", subj_names)
            self.assertIn("triage.json", subj_names)

            by_name = {fn["name"]: fn for fn in ver.manifest["functions"]}
            sp = by_name["SplitPayment"]
            self.assertEqual(sp["verdict"], "VERIFIED")
            self.assertEqual(sp["spec_lock_status"], "locked")
            self.assertIsNotNone(sp["locked_spec_hash"])
            self.assertEqual(sp["spec_hash"], sp["locked_spec_hash"])
            self.assertEqual(sp["purity"], "pure")
            self.assertEqual(sp["numeric_semantics"], "BigInteger")
            self.assertEqual(sp["invocation"]["class"], "witness.bundle.split_payment.__default")
            self.assertEqual(sp["contracts"]["pre_check_method"], "preSplitPayment")
            self.assertEqual(sp["contracts"]["post_check_method"], "postSplitPayment")
            self.assertEqual(sp["parameters"][0]["range"], {"min": 0, "max": None})
            self.assertEqual(sp["parameters"][1]["range"], {"min": 1, "max": None})

            pt = by_name["PostTransaction"]
            self.assertEqual(pt["verdict"], "VERIFIED")
            self.assertEqual(pt["spec_lock_status"], "inline")
            self.assertIsNone(pt["locked_spec_hash"])
            self.assertEqual(pt["return_shape"], "tuple")
            self.assertEqual(pt["java_return_type"], "dafny.Tuple2")
            self.assertEqual([r["name"] for r in pt["results"]], ["accepted", "newBalance"])
            self.assertEqual(pt["parameters"][0]["range"], {"min": None, "max": None})
            self.assertEqual(pt["contracts"]["pre_check_method"], "prePostTransaction")
            self.assertEqual(pt["contracts"]["post_check_method"], "postPostTransaction")

            pl = by_name["PostLedger"]
            self.assertEqual(pl["verdict"], "VERIFIED")
            self.assertEqual(pl["purity"], "stateful")
            self.assertEqual(pl["spec_lock_status"], "locked")
            self.assertIsNotNone(pl["locked_spec_hash"])
            self.assertEqual(pl["invocation"]["kind"], "state_passing")
            self.assertEqual(pl["invocation"]["state_type"], "witness.bundle.post_ledger.LedgerState")
            self.assertEqual(pl["invocation"]["state_parameter"], "state")
            self.assertEqual(pl["invocation"]["state_result"], "nextState")
            self.assertEqual(pl["invocation"]["initializer"]["method"], "InitLedger")
            self.assertEqual(pl["invocation"]["initializer"]["parameters"][0]["range"], {"min": 0, "max": None})
            self.assertEqual(pl["invocation"]["initializer"]["pre_check_method"], "preInitLedger")
            self.assertEqual(pl["invocation"]["initializer"]["post_check_method"], "postInitLedger")
            self.assertEqual([r["name"] for r in pl["results"]], ["nextState", "accepted", "balanceCents"])
            dt_names_in_manifest = {dt["name"] for dt in ver.manifest["datatypes"]}
            self.assertIn("LedgerState", dt_names_in_manifest)

            # Live Pure-Java 17+ Consumer Test:
            # Verify Sigstore v0.3 `bundle.sigstore.json` (DSSEv1 PAE Ed25519 + in-toto subjects)
            # using ONLY JDK stdlib, load `code.jar` in an isolated URLClassLoader, and call
            # both functions + boolean pre/post contract checkers.
            consumer_dir = tmp_path / "consumer"
            consumer_dir.mkdir()
            consumer_src = consumer_dir / "ConsumerCheck.java"
            consumer_src.write_text(
                """\
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ConsumerCheck {
  static String jsonStr(String json, String key) {
    Matcher m = Pattern.compile("\\"" + Pattern.quote(key) + "\\"\\\\s*:\\\\s*\\"([^\\"]+)\\"").matcher(json);
    if (!m.find()) throw new AssertionError("Missing key: " + key);
    return m.group(1);
  }

  public static void main(String[] args) throws Exception {
    Path bundleDir = Path.of(args[0]);
    Path pubPemPath = Path.of(args[1]);

    byte[] jarBytes = Files.readAllBytes(bundleDir.resolve("code.jar"));
    byte[] manifestBytes = Files.readAllBytes(bundleDir.resolve("witness-manifest.json"));
    String bundleSigJson = Files.readString(bundleDir.resolve("bundle.sigstore.json"));

    assert "application/vnd.dev.sigstore.bundle.v0.3+json".equals(jsonStr(bundleSigJson, "mediaType"));
    String payloadType = jsonStr(bundleSigJson, "payloadType");
    assert "application/vnd.in-toto+json".equals(payloadType);
    byte[] statementBytes = Base64.getDecoder().decode(jsonStr(bundleSigJson, "payload"));
    String statementJson = new String(statementBytes, StandardCharsets.UTF_8);

    MessageDigest md = MessageDigest.getInstance("SHA-256");
    String jarSha = HexFormat.of().formatHex(md.digest(jarBytes));
    md.reset();
    String manifestSha = HexFormat.of().formatHex(md.digest(manifestBytes));

    assert statementJson.contains(jarSha) : "Statement missing code.jar sha256";
    assert statementJson.contains(manifestSha) : "Statement missing witness-manifest.json sha256";

    String pem = Files.readString(pubPemPath)
        .replace("-----BEGIN PUBLIC KEY-----", "")
        .replace("-----END PUBLIC KEY-----", "")
        .replaceAll("\\\\s+", "");
    byte[] spki = Base64.getDecoder().decode(pem);
    PublicKey pubKey = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));

    byte[] ptBytes = payloadType.getBytes(StandardCharsets.UTF_8);
    byte[] prefix = ("DSSEv1 " + ptBytes.length + " " + payloadType + " " + statementBytes.length + " ")
        .getBytes(StandardCharsets.UTF_8);
    byte[] pae = new byte[prefix.length + statementBytes.length];
    System.arraycopy(prefix, 0, pae, 0, prefix.length);
    System.arraycopy(statementBytes, 0, pae, prefix.length, statementBytes.length);

    Signature verifier = Signature.getInstance("Ed25519");
    verifier.initVerify(pubKey);
    verifier.update(pae);
    assert verifier.verify(Base64.getDecoder().decode(jsonStr(bundleSigJson, "sig")))
        : "Ed25519 DSSE signature check failed";

    try (URLClassLoader loader = new URLClassLoader(
        new URL[]{bundleDir.resolve("code.jar").toUri().toURL()},
        ClassLoader.getPlatformClassLoader())) {
      Class<?> spCls = Class.forName("witness.bundle.split_payment.__default", true, loader);
      Method preSp = spCls.getMethod("preSplitPayment", BigInteger.class, BigInteger.class);
      assert Boolean.TRUE.equals(preSp.invoke(null, BigInteger.valueOf(100), BigInteger.valueOf(3)));
      assert Boolean.FALSE.equals(preSp.invoke(null, BigInteger.valueOf(100), BigInteger.ZERO));
      assert Boolean.FALSE.equals(preSp.invoke(null, BigInteger.valueOf(-1), BigInteger.valueOf(3)));

      Method spMethod = spCls.getMethod("SplitPayment", BigInteger.class, BigInteger.class);
      Object shares = spMethod.invoke(null, BigInteger.valueOf(100), BigInteger.valueOf(3));

      Class<?> seqCls = Class.forName("dafny.DafnySequence", true, loader);
      Method postSp = spCls.getMethod("postSplitPayment", BigInteger.class, BigInteger.class, seqCls);
      assert Boolean.TRUE.equals(postSp.invoke(null, BigInteger.valueOf(100), BigInteger.valueOf(3), shares));

      // Forged wrong shares `[33, 33, 33]` must fail post_splitPayment!
      Class<?> tdCls = Class.forName("dafny.TypeDescriptor", true, loader);
      Object bigIntTd = tdCls.getField("BIG_INTEGER").get(null);
      Method fromList = seqCls.getMethod("fromList", tdCls, java.util.List.class);
      Object badShares = fromList.invoke(null, bigIntTd,
          java.util.List.of(BigInteger.valueOf(33), BigInteger.valueOf(33), BigInteger.valueOf(33)));
      assert Boolean.FALSE.equals(postSp.invoke(null, BigInteger.valueOf(100), BigInteger.valueOf(3), badShares));

      Class<?> ptCls = Class.forName("witness.bundle.post_transaction.__default", true, loader);
      Method prePt = ptCls.getMethod("prePostTransaction", BigInteger.class, BigInteger.class);
      Method ptMethod = ptCls.getMethod("PostTransaction", BigInteger.class, BigInteger.class);
      Class<?> tup2Cls = Class.forName("dafny.Tuple2", true, loader);
      Method postPt = ptCls.getMethod("postPostTransaction", BigInteger.class, BigInteger.class, tup2Cls);

      // Deposit into an overdrawn account must succeed (no `balanceCents > 0` bug).
      assert Boolean.TRUE.equals(prePt.invoke(null, BigInteger.valueOf(-500), BigInteger.valueOf(2000)));
      Object depTup = ptMethod.invoke(null, BigInteger.valueOf(-500), BigInteger.valueOf(2000));
      assert Boolean.TRUE.equals(depTup.getClass().getMethod("dtor__0").invoke(depTup));
      assert BigInteger.valueOf(1500).equals(depTup.getClass().getMethod("dtor__1").invoke(depTup));
      assert Boolean.TRUE.equals(postPt.invoke(null, BigInteger.valueOf(-500), BigInteger.valueOf(2000), depTup));

      // Overdraft with penalty and rejected overdraft also pass postPostTransaction:
      Object penTup = ptMethod.invoke(null, BigInteger.valueOf(1000), BigInteger.valueOf(-2001));
      assert Boolean.TRUE.equals(penTup.getClass().getMethod("dtor__0").invoke(penTup));
      assert BigInteger.valueOf(-2001).equals(penTup.getClass().getMethod("dtor__1").invoke(penTup));
      assert Boolean.TRUE.equals(postPt.invoke(null, BigInteger.valueOf(1000), BigInteger.valueOf(-2001), penTup));

      // Pre-fee candidate between -2500 and -1500 would push post-fee below -2500, so it must be rejected:
      Object floorRejTup = ptMethod.invoke(null, BigInteger.valueOf(1000), BigInteger.valueOf(-3000));
      assert Boolean.FALSE.equals(floorRejTup.getClass().getMethod("dtor__0").invoke(floorRejTup));
      assert BigInteger.valueOf(1000).equals(floorRejTup.getClass().getMethod("dtor__1").invoke(floorRejTup));
      assert Boolean.TRUE.equals(postPt.invoke(null, BigInteger.valueOf(1000), BigInteger.valueOf(-3000), floorRejTup));

      Object rejTup = ptMethod.invoke(null, BigInteger.valueOf(1000), BigInteger.valueOf(-4000));
      assert Boolean.FALSE.equals(rejTup.getClass().getMethod("dtor__0").invoke(rejTup));
      assert BigInteger.valueOf(1000).equals(rejTup.getClass().getMethod("dtor__1").invoke(rejTup));
      assert Boolean.TRUE.equals(postPt.invoke(null, BigInteger.valueOf(1000), BigInteger.valueOf(-4000), rejTup));

      // Corrupted tuple result must fail postPostTransaction:
      Object badTup = tup2Cls.getConstructor(Object.class, Object.class).newInstance(Boolean.TRUE, BigInteger.valueOf(9999));
      assert Boolean.FALSE.equals(postPt.invoke(null, BigInteger.valueOf(-500), BigInteger.valueOf(2000), badTup));

      // Stateful state_passing flow on PostLedger + InitLedger:
      Class<?> plCls = Class.forName("witness.bundle.post_ledger.__default", true, loader);
      Class<?> stateCls = Class.forName("witness.bundle.post_ledger.LedgerState", true, loader);
      Class<?> tup3Cls = Class.forName("dafny.Tuple3", true, loader);
      Method preInit = plCls.getMethod("preInitLedger", BigInteger.class);
      Method initLedger = plCls.getMethod("InitLedger", BigInteger.class);
      Method postInit = plCls.getMethod("postInitLedger", BigInteger.class, stateCls);
      Method preLedger = plCls.getMethod("prePostLedger", stateCls, BigInteger.class);
      Method postLedger = plCls.getMethod("PostLedger", stateCls, BigInteger.class);
      Method postCheckLedger = plCls.getMethod("postPostLedger", stateCls, BigInteger.class, tup3Cls);

      assert Boolean.FALSE.equals(preInit.invoke(null, BigInteger.valueOf(-1)));
      assert Boolean.TRUE.equals(preInit.invoke(null, BigInteger.valueOf(1000)));
      Object state0 = initLedger.invoke(null, BigInteger.valueOf(1000));
      assert Boolean.TRUE.equals(postInit.invoke(null, BigInteger.valueOf(1000), state0));

      // Precondition false (amountCents == 0): postPostLedger follows (pre ==> post) and returns true:
      assert Boolean.FALSE.equals(preLedger.invoke(null, state0, BigInteger.ZERO));
      Object dummyStateZero = tup3Cls.getConstructor(Object.class, Object.class, Object.class)
          .newInstance(state0, Boolean.FALSE, BigInteger.valueOf(9999));
      assert Boolean.TRUE.equals(postCheckLedger.invoke(null, state0, BigInteger.ZERO, dummyStateZero));

      // Row 1: withdrawal (-2001) triggers $10 penalty -> balance -2001, txCount 1
      assert Boolean.TRUE.equals(preLedger.invoke(null, state0, BigInteger.valueOf(-2001)));
      Object r1Tup = postLedger.invoke(null, state0, BigInteger.valueOf(-2001));
      Object state1 = r1Tup.getClass().getMethod("dtor__0").invoke(r1Tup);
      assert Boolean.TRUE.equals(r1Tup.getClass().getMethod("dtor__1").invoke(r1Tup));
      assert BigInteger.valueOf(-2001).equals(r1Tup.getClass().getMethod("dtor__2").invoke(r1Tup));
      assert Boolean.TRUE.equals(postCheckLedger.invoke(null, state0, BigInteger.valueOf(-2001), r1Tup));

      // Row 2: pre-fee candidate -2000 (with $10 fee -> -3000 < -2500) must be rejected unchanged:
      Object rFloorRejTup = postLedger.invoke(null, state0, BigInteger.valueOf(-3000));
      Object stateFloorRej = rFloorRejTup.getClass().getMethod("dtor__0").invoke(rFloorRejTup);
      assert Boolean.FALSE.equals(rFloorRejTup.getClass().getMethod("dtor__1").invoke(rFloorRejTup));
      assert BigInteger.valueOf(1000).equals(rFloorRejTup.getClass().getMethod("dtor__2").invoke(rFloorRejTup));
      assert state0.equals(stateFloorRej);
      assert Boolean.TRUE.equals(postCheckLedger.invoke(null, state0, BigInteger.valueOf(-3000), rFloorRejTup));

      // Row 3: deposit (2500) -> balance 499, txCount 2
      Object r2Tup = postLedger.invoke(null, state1, BigInteger.valueOf(2500));
      Object state2 = r2Tup.getClass().getMethod("dtor__0").invoke(r2Tup);
      assert Boolean.TRUE.equals(r2Tup.getClass().getMethod("dtor__1").invoke(r2Tup));
      assert BigInteger.valueOf(499).equals(r2Tup.getClass().getMethod("dtor__2").invoke(r2Tup));
      assert Boolean.TRUE.equals(postCheckLedger.invoke(null, state1, BigInteger.valueOf(2500), r2Tup));

      // Row 3: overdraft limit (-4000) -> rejected, state unchanged (state3.equals(state2))
      Object r3Tup = postLedger.invoke(null, state2, BigInteger.valueOf(-4000));
      Object state3 = r3Tup.getClass().getMethod("dtor__0").invoke(r3Tup);
      assert Boolean.FALSE.equals(r3Tup.getClass().getMethod("dtor__1").invoke(r3Tup));
      assert BigInteger.valueOf(499).equals(r3Tup.getClass().getMethod("dtor__2").invoke(r3Tup));
      assert state2.equals(state3);
      assert Boolean.TRUE.equals(postCheckLedger.invoke(null, state2, BigInteger.valueOf(-4000), r3Tup));

      // Corrupted state_passing result fails postPostLedger:
      Object badLedger = tup3Cls.getConstructor(Object.class, Object.class, Object.class)
          .newInstance(state1, Boolean.TRUE, BigInteger.valueOf(9999));
      assert Boolean.FALSE.equals(postCheckLedger.invoke(null, state1, BigInteger.valueOf(2500), badLedger));

      // Corrupted txCount ONLY (balanceCents == 499, accepted == true, but txCount == 0 instead of 2) must fail:
      Object wrongTxState = initLedger.invoke(null, BigInteger.valueOf(499));
      Object badTxTup = tup3Cls.getConstructor(Object.class, Object.class, Object.class)
          .newInstance(wrongTxState, Boolean.TRUE, BigInteger.valueOf(499));
      assert Boolean.FALSE.equals(postCheckLedger.invoke(null, state1, BigInteger.valueOf(2500), badTxTup));
    }
    System.out.println("BUNDLE_JAVA_OK");
  }
}
"""
            )
            comp = subprocess.run(
                [javac_bin, "--release", "17", "-d", str(consumer_dir), str(consumer_src)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp.returncode, 0, msg=f"javac failed:\n{comp.stdout}\n{comp.stderr}")

            run = subprocess.run(
                [java_bin, "-ea", "-cp", str(consumer_dir), "ConsumerCheck", str(bundle_dir_1), str(pub_pem)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(run.returncode, 0, msg=f"java failed:\n{run.stdout}\n{run.stderr}")
            self.assertEqual(run.stdout.strip(), "BUNDLE_JAVA_OK")

            # Tamper detection on witness-manifest.json and code.jar:
            orig_manifest = r1.manifest_path.read_text()
            r1.manifest_path.write_text(orig_manifest.replace("payments-core", "tampered-core"))
            tampered = verify_jvm_bundle(bundle_dir_1, public_key=pub_pem)
            self.assertFalse(tampered.valid)
            r1.manifest_path.write_text(orig_manifest)

            # Wrong public key must be rejected:
            priv_2 = tmp_path / "other.pem"
            pub_2 = tmp_path / "other.pub.pem"
            generate_signing_keypair(priv_2, pub_2)
            wrong_key = verify_jvm_bundle(bundle_dir_1, public_key=pub_2)
            self.assertFalse(wrong_key.valid)

            # `--require-locked-specs` must reject unlocked inputs:
            locked_only = build_jvm_bundle(
                [tup_dfy],
                out_dir=tmp_path / "b_locked_req",
                allow_unsigned=True,
                require_locked_specs=True,
            )
            self.assertFalse(locked_only.success)
            assert locked_only.error is not None
            self.assertIn("locked spec required", locked_only.error.lower())

    def test_bundle_refuses_cheating_and_buggy_proofs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_bundle_sec_") as tmp:
            tmp_path = Path(tmp)
            cheat_dfy = tmp_path / "cheat.dfy"
            cheat_dfy.write_text(CHEATING_DFY)
            r_cheat = build_jvm_bundle([cheat_dfy], out_dir=tmp_path / "b1", allow_unsigned=True)
            self.assertFalse(r_cheat.success)
            assert r_cheat.error is not None
            self.assertIn("anti-cheat", r_cheat.error.lower())

            bug_dfy = tmp_path / "buggy.dfy"
            bug_dfy.write_text(BUGGY_DFY)
            r_bug = build_jvm_bundle([bug_dfy], out_dir=tmp_path / "b2", allow_unsigned=True)
            self.assertFalse(r_bug.success)


@unittest.skipUnless(
    _resolve_dafny() is not None and _resolve_dotnet_bin() is not None,
    "Requires Dafny toolchain and .NET SDK",
)
class TestLiveDotnetBundleEndToEnd(unittest.TestCase):
    def test_ecma335_scanner_catches_forbidden_clr_refs(self) -> None:
        dotnet_bin = _resolve_dotnet_bin()
        assert dotnet_bin is not None
        with tempfile.TemporaryDirectory(prefix="witness_clr_scan_") as tmp:
            tmp_path = Path(tmp)
            cases = [
                ("System.IO.File.Exists(\"x\");", "no_io"),
                ("_ = System.DateTime.UtcNow;", "no_clock"),
                ("_ = new System.Threading.Thread(() => {});", "no_threads"),
                ("_ = new System.Random().Next();", "no_random"),
            ]
            for idx, (stmt, expected_flag) in enumerate(cases):
                pdir = tmp_path / f"case_{idx}"
                pdir.mkdir()
                (pdir / "Bad.csproj").write_text(
                    "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup>"
                    "<TargetFramework>net8.0</TargetFramework><OutputType>Library</OutputType>"
                    "<AssemblyName>bad</AssemblyName></PropertyGroup></Project>"
                )
                (pdir / "Bad.cs").write_text(
                    f"public static class Bad {{ public static void Run() {{ {stmt} }} }}"
                )
                out_d = pdir / "out"
                b = subprocess.run(
                    [dotnet_bin, "build", str(pdir / "Bad.csproj"), "-c", "Release", "-o", str(out_d)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(b.returncode, 0, msg=b.stdout + b.stderr)
                res = scan_dotnet_assembly(out_d / "bad.dll")
                self.assertFalse(res[expected_flag], msg=f"Failed to flag {stmt}: {res}")
                self.assertTrue(res["violations"])

    def test_signed_dotnet_bundle_determinism_tamper_and_pure_clr_loader(self) -> None:
        dotnet_bin = _resolve_dotnet_bin()
        assert dotnet_bin is not None
        consumer_tfm = _detect_consumer_dotnet_tfm(dotnet_bin)

        with tempfile.TemporaryDirectory(prefix="witness_dotnet_bundle_") as tmp:
            tmp_path = Path(tmp)
            pt_dfy = tmp_path / "post_transaction.dfy"
            pt_dfy.write_text(NAMED_POST_TRANSACTION_DFY)
            priv_pem = tmp_path / "ec.pem"
            pub_pem = tmp_path / "ec.pub.pem"
            generate_signing_keypair(priv_pem, pub_pem, algorithm="ecdsa-p256")

            triage_json = tmp_path / "triage.json"
            triage_json.write_text(
                json.dumps(
                    {
                        "format_version": "1",
                        "original_requirement": "Split payments and post transactions",
                        "verifiable_core": [
                            {"name": "SplitPayment", "summary": "Split", "requirement": "", "rationale": "Pure"},
                            {"name": "PostTransaction", "summary": "Tx", "requirement": "", "rationale": "Pure"},
                            {"name": "PostLedger", "summary": "Ledger", "requirement": "", "rationale": "Pure"},
                        ],
                        "unprovable_requirements": [
                            {
                                "name": "LedgerDB",
                                "summary": "Persist ledger rows",
                                "boundary_contract": "Commits only when accepted == true",
                                "rationale": "Database I/O",
                            }
                        ],
                    }
                )
            )

            inputs = [SPLIT_PAYMENT_DFY, pt_dfy, POST_LEDGER_DFY]
            b1 = tmp_path / "dotnet_b1"
            r1 = build_dotnet_bundle(
                inputs,
                out_dir=b1,
                bundle_name="payments-dotnet",
                bundle_version="0.1.0",
                signing_key=priv_pem,
                triage_path=triage_json,
            )
            self.assertTrue(r1.success, msg=r1.error)
            self.assertEqual(r1.runtime, "dotnet")
            assert r1.code_artifact_path and r1.manifest_path and r1.sig_path and r1.triage_path

            # Second independent build yields byte-identical code.dll SHA-256.
            b2 = tmp_path / "dotnet_b2"
            r2 = build_dotnet_bundle(
                inputs,
                out_dir=b2,
                bundle_name="payments-dotnet",
                bundle_version="0.1.0",
                signing_key=priv_pem,
            )
            self.assertTrue(r2.success, msg=r2.error)
            self.assertEqual(r1.code_artifact_sha256, r2.code_artifact_sha256)

            ver = verify_bundle(b1, public_key=pub_pem)
            self.assertTrue(ver.valid, msg=ver.errors)
            assert ver.manifest is not None
            dn_schema = json.loads(_DOTNET_MANIFEST_SCHEMA_PATH.read_text())
            _assert_valid_schema_doc(ver.manifest, dn_schema)

            by_name = {fn["name"]: fn for fn in ver.manifest["functions"]}
            pt = by_name["PostTransaction"]
            self.assertEqual(pt["return_shape"], "out_params")
            self.assertEqual(pt["clr_return_type"], "System.Void")
            self.assertEqual([r["name"] for r in pt["results"]], ["accepted", "newBalance"])

            pl = by_name["PostLedger"]
            self.assertEqual(pl["purity"], "stateful")
            self.assertEqual(pl["invocation"]["kind"], "state_passing")
            self.assertEqual(pl["invocation"]["state_type"], "Witness.Bundle.PostLedger.LedgerState")
            self.assertEqual(pl["invocation"]["initializer"]["method"], "InitLedger")
            self.assertEqual(pl["invocation"]["initializer"]["pre_check_method"], "preInitLedger")
            self.assertEqual(pl["invocation"]["initializer"]["post_check_method"], "postInitLedger")

            # Pure zero-NuGet .NET host: verify Sigstore v0.3 ECDSA P-256 DSSE + load code.dll via AssemblyLoadContext
            cdir = tmp_path / "consumer_cs"
            cdir.mkdir()
            (cdir / "ConsumerCheck.csproj").write_text(
                f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>{consumer_tfm}</TargetFramework>
    <OutputType>Exe</OutputType>
  </PropertyGroup>
</Project>
"""
            )
            (cdir / "Program.cs").write_text(
                """using System;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

string bundleDir = args[0];
string pubPemPath = args[1];

byte[] dllBytes = File.ReadAllBytes(Path.Combine(bundleDir, "code.dll"));
byte[] manifestBytes = File.ReadAllBytes(Path.Combine(bundleDir, "witness-manifest.json"));
using JsonDocument sigDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(bundleDir, "bundle.sigstore.json")));
var env = sigDoc.RootElement.GetProperty("dsseEnvelope");
string payloadType = env.GetProperty("payloadType").GetString()!;
byte[] statementBytes = Convert.FromBase64String(env.GetProperty("payload").GetString()!);
byte[] sigBytes = Convert.FromBase64String(env.GetProperty("signatures")[0].GetProperty("sig").GetString()!);

string dllSha = Convert.ToHexString(SHA256.HashData(dllBytes)).ToLowerInvariant();
string mfSha = Convert.ToHexString(SHA256.HashData(manifestBytes)).ToLowerInvariant();
using JsonDocument stmtDoc = JsonDocument.Parse(statementBytes);
var subjects = stmtDoc.RootElement.GetProperty("subject").EnumerateArray()
    .ToDictionary(s => s.GetProperty("name").GetString()!, s => s.GetProperty("digest").GetProperty("sha256").GetString()!);
if (subjects["code.dll"] != dllSha || subjects["witness-manifest.json"] != mfSha)
  throw new Exception("in-toto subject digest mismatch");

byte[] prefix = Encoding.UTF8.GetBytes($"DSSEv1 {Encoding.UTF8.GetByteCount(payloadType)} {payloadType} {statementBytes.Length} ");
byte[] pae = new byte[prefix.Length + statementBytes.Length];
Buffer.BlockCopy(prefix, 0, pae, 0, prefix.Length);
Buffer.BlockCopy(statementBytes, 0, pae, prefix.Length, statementBytes.Length);

using var ecdsa = ECDsa.Create();
ecdsa.ImportFromPem(File.ReadAllText(pubPemPath));
if (!ecdsa.VerifyData(pae, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
  throw new Exception("ECDSA P-256 DSSE signature verification failed");

var alc = new AssemblyLoadContext("witness-test", isCollectible: true);
using var dllStream = new MemoryStream(dllBytes);
Assembly asm = alc.LoadFromStream(dllStream);

Type spType = asm.GetType("Witness.Bundle.SplitPayment.__default", throwOnError: true)!;
object shares = spType.GetMethod("SplitPayment")!.Invoke(null, new object[] { new BigInteger(100), new BigInteger(3) })!;
if (!(bool)spType.GetMethod("postSplitPayment")!.Invoke(null, new object[] { new BigInteger(100), new BigInteger(3), shares })!)
  throw new Exception("postSplitPayment failed");

Type ptType = asm.GetType("Witness.Bundle.PostTransaction.__default", throwOnError: true)!;
if (!(bool)ptType.GetMethod("prePostTransaction")!.Invoke(null, new object[] { new BigInteger(-500), new BigInteger(2000) })!)
  throw new Exception("prePostTransaction failed");
object?[] ptArgs = new object?[] { new BigInteger(-500), new BigInteger(2000), null, null };
ptType.GetMethod("PostTransaction")!.Invoke(null, ptArgs);
if (!(bool)ptArgs[2]! || (BigInteger)ptArgs[3]! != new BigInteger(1500))
  throw new Exception($"Unexpected PostTransaction result: {ptArgs[2]}, {ptArgs[3]}");
if (!(bool)ptType.GetMethod("postPostTransaction")!.Invoke(null, new object?[] { new BigInteger(-500), new BigInteger(2000), ptArgs[2], ptArgs[3] })!)
  throw new Exception("postPostTransaction failed on valid result");
if ((bool)ptType.GetMethod("postPostTransaction")!.Invoke(null, new object?[] { new BigInteger(-500), new BigInteger(2000), true, new BigInteger(9999) })!)
  throw new Exception("postPostTransaction accepted corrupted result");

object?[] ptFloorArgs = new object?[] { new BigInteger(1000), new BigInteger(-3000), null, null };
ptType.GetMethod("PostTransaction")!.Invoke(null, ptFloorArgs);
if ((bool)ptFloorArgs[2]! || (BigInteger)ptFloorArgs[3]! != new BigInteger(1000))
  throw new Exception($"Expected fee-inclusive -2500 floor rejection, got {ptFloorArgs[2]}, {ptFloorArgs[3]}");
if (!(bool)ptType.GetMethod("postPostTransaction")!.Invoke(null, new object?[] { new BigInteger(1000), new BigInteger(-3000), ptFloorArgs[2], ptFloorArgs[3] })!)
  throw new Exception("postPostTransaction failed on floor rejection");

Type plType = asm.GetType("Witness.Bundle.PostLedger.__default", throwOnError: true)!;
if ((bool)plType.GetMethod("preInitLedger")!.Invoke(null, new object[] { new BigInteger(-1) })!)
  throw new Exception("preInitLedger should reject negative opening balance");
object state0 = plType.GetMethod("InitLedger")!.Invoke(null, new object[] { new BigInteger(1000) })!;
if (!(bool)plType.GetMethod("postInitLedger")!.Invoke(null, new object[] { new BigInteger(1000), state0 })!)
  throw new Exception("postInitLedger failed");
if ((bool)plType.GetMethod("prePostLedger")!.Invoke(null, new object?[] { state0, new BigInteger(0) })!)
  throw new Exception("prePostLedger should reject 0 amount");

object?[] plFloorArgs = new object?[] { state0, new BigInteger(-3000), null, null, null };
plType.GetMethod("PostLedger")!.Invoke(null, plFloorArgs);
if ((bool)plFloorArgs[3]! || (BigInteger)plFloorArgs[4]! != new BigInteger(1000))
  throw new Exception("PostLedger should reject withdrawal pushing post-fee balance below -2500");
if (!(bool)plType.GetMethod("postPostLedger")!.Invoke(null, new object?[] { state0, new BigInteger(-3000), plFloorArgs[2], plFloorArgs[3], plFloorArgs[4] })!)
  throw new Exception("postPostLedger failed on floor rejection");

object?[] plArgs1 = new object?[] { state0, new BigInteger(-2001), null, null, null };
plType.GetMethod("PostLedger")!.Invoke(null, plArgs1);
if (!(bool)plArgs1[3]! || (BigInteger)plArgs1[4]! != new BigInteger(-2001))
  throw new Exception("Unexpected PostLedger row 1 output");
if (!(bool)plType.GetMethod("postPostLedger")!.Invoke(null, new object?[] { state0, new BigInteger(-2001), plArgs1[2], plArgs1[3], plArgs1[4] })!)
  throw new Exception("postPostLedger failed on row 1");

object state1 = plArgs1[2]!;
object?[] plArgs2 = new object?[] { state1, new BigInteger(2500), null, null, null };
plType.GetMethod("PostLedger")!.Invoke(null, plArgs2);
if (!(bool)plArgs2[3]! || (BigInteger)plArgs2[4]! != new BigInteger(499))
  throw new Exception("Unexpected PostLedger row 2 output");
if ((bool)plType.GetMethod("postPostLedger")!.Invoke(null, new object?[] { state1, new BigInteger(2500), state1, true, new BigInteger(9999) })!)
  throw new Exception("postPostLedger accepted corrupted result");

Console.WriteLine("BUNDLE_DOTNET_OK");
"""
            )
            run = subprocess.run(
                [dotnet_bin, "run", "--project", str(cdir / "ConsumerCheck.csproj"), "--", str(b1), str(pub_pem)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(run.returncode, 0, msg=run.stdout + run.stderr)
            self.assertEqual(run.stdout.strip().splitlines()[-1], "BUNDLE_DOTNET_OK")

            # Tamper detection on witness-manifest.json and wrong key rejection:
            orig = r1.manifest_path.read_text()
            r1.manifest_path.write_text(orig.replace("payments-dotnet", "evil-dotnet"))
            self.assertFalse(verify_bundle(b1, public_key=pub_pem).valid)
            r1.manifest_path.write_text(orig)

            priv_other = tmp_path / "other_ec.pem"
            pub_other = tmp_path / "other_ec.pub.pem"
            generate_signing_keypair(priv_other, pub_other, algorithm="ecdsa-p256")
            self.assertFalse(verify_bundle(b1, public_key=pub_other).valid)


@unittest.skipUnless(_resolve_dafny() is not None, "Requires Dafny toolchain")
class TestBuildProvenanceAttestation(unittest.TestCase):
    def test_build_verified_signing_and_attest_verify_for_py_and_java(self) -> None:
        tools = _resolve_java_tools()
        att_schema = json.loads(_BUILD_ATTESTATION_SCHEMA_PATH.read_text())

        with tempfile.TemporaryDirectory(prefix="witness_build_att_") as tmp:
            tmp_path = Path(tmp)
            pt_dfy = tmp_path / "post_transaction.dfy"
            pt_dfy.write_text(NAMED_POST_TRANSACTION_DFY)

            priv_ed = tmp_path / "ed.pem"
            pub_ed = tmp_path / "ed.pub.pem"
            generate_signing_keypair(priv_ed, pub_ed, algorithm="ed25519")

            out_py = tmp_path / "out_py"
            r_py = build_verified(
                pt_dfy,
                target="py",
                out_dir=out_py,
                dafny_bin=_resolve_dafny(),
                signing_key=priv_ed,
            )
            self.assertTrue(r_py.success, msg=r_py.error)
            assert r_py.attestation_path is not None and r_py.wrapper_path is not None
            self.assertTrue(r_py.attestation_path.exists())

            ver_py = verify_build_attestation(r_py.attestation_path, public_key=pub_ed)
            self.assertTrue(ver_py.valid, msg=ver_py.errors)
            assert ver_py.manifest is not None
            _assert_valid_schema_doc(ver_py.manifest, att_schema)

            # Tampering with emitted artifact breaks attestation verification.
            orig_py = r_py.wrapper_path.read_text()
            r_py.wrapper_path.write_text(orig_py + "\n# tampered\n")
            self.assertFalse(verify_build_attestation(r_py.attestation_path, public_key=pub_ed).valid)
            r_py.wrapper_path.write_text(orig_py)

            # Wrong public key must fail.
            priv_2 = tmp_path / "ed2.pem"
            pub_2 = tmp_path / "ed2.pub.pem"
            generate_signing_keypair(priv_2, pub_2, algorithm="ed25519")
            self.assertFalse(verify_build_attestation(r_py.attestation_path, public_key=pub_2).valid)

            if tools is not None:
                priv_ec = tmp_path / "ec.pem"
                pub_ec = tmp_path / "ec.pub.pem"
                generate_signing_keypair(priv_ec, pub_ec, algorithm="ecdsa-p256")
                out_java = tmp_path / "out_java"
                r_java = build_verified(
                    pt_dfy,
                    target="java",
                    out_dir=out_java,
                    dafny_bin=_resolve_dafny(),
                    signing_key=priv_ec,
                )
                self.assertTrue(r_java.success, msg=r_java.error)
                assert r_java.attestation_path is not None
                ver_java = verify_build_attestation(r_java.attestation_path, public_key=pub_ec)
                self.assertTrue(ver_java.valid, msg=ver_java.errors)
                assert ver_java.manifest is not None
                _assert_valid_schema_doc(ver_java.manifest, att_schema)


@unittest.skipUnless(_resolve_dafny() is not None, "Requires Dafny toolchain")
class TestContractCheckerEquivalenceAndTriageDrift(unittest.TestCase):
    def test_post_checker_equivalence_catches_omitted_clause(self) -> None:
        dfy_path = _REPO_ROOT / "src" / "post_ledger.dfy"
        raw_source = dfy_path.read_text()
        sig = parse_primary_signature(raw_source)
        returns, requires, ensures = _parse_method_details(raw_source, sig.method_name)

        decls, meta = _build_checkers_for_method(
            sig,
            returns,
            requires,
            ensures,
            include_pre=True,
            include_post=True,
            include_individual=True,
            independent_individual=True,
            wrap_multi_return_tuple=True,
        )
        # Body must use `==>` (pre ==> post), not `&&`
        post_decl = next(d for d in decls if d.startswith("function postPostLedger("))
        self.assertIn("==>", post_decl)

        with tempfile.TemporaryDirectory(prefix="witness_eq_check_") as tmp:
            tmp_path = Path(tmp)
            ok_src = raw_source.rstrip() + "\n\n" + "\n\n".join(decls) + "\n"
            ok, err = _verify_checkers_encode_contracts(
                ok_src,
                binary=_resolve_dafny(),
                verify_path=tmp_path / "ok_eq.dfy",
                sig=sig,
                returns=returns,
                meta=meta,
                independent_individual=True,
                wrap_multi_return_tuple=True,
            )
            self.assertTrue(ok, msg=err)

            # Corrupt ONLY the synthesized postPostLedger body so it ignores txCount
            # (simulating a buggy/narrower post checker that skips nextState.txCount)
            idx = ok_src.index("function postPostLedger(")
            head, tail = ok_src[:idx], ok_src[idx:]
            bad_tail = tail.replace("state.txCount + 1", "nextState.txCount", 1)
            self.assertNotEqual(tail, bad_tail)
            bad_src = head + bad_tail
            bad_src_check, bad_err = _verify_checkers_encode_contracts(
                bad_src,
                binary=_resolve_dafny(),
                verify_path=tmp_path / "bad_eq.dfy",
                sig=sig,
                returns=returns,
                meta=meta,
                independent_individual=True,
                wrap_multi_return_tuple=True,
            )
            self.assertFalse(bad_src_check)
            self.assertTrue(bool(bad_err))

    @unittest.skipUnless(_resolve_java_tools() is not None, "Requires javac/java")
    def test_triage_structural_and_text_drift_and_missing_jar_checker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_triage_drift_") as tmp:
            tmp_path = Path(tmp)
            spec_dir = tmp_path / "specs"
            src_dir = tmp_path / "src"
            spec_dir.mkdir()
            src_dir.mkdir()

            dfy_src = (_REPO_ROOT / "src" / "post_ledger.dfy").read_text()
            dfy_file = src_dir / "post_ledger.dfy"
            dfy_file.write_text(dfy_src)
            shutil.copy2(_REPO_ROOT / "specs" / "PostLedger.locked.json", spec_dir / "PostLedger.locked.json")

            priv_pem = tmp_path / "ed.pem"
            pub_pem = tmp_path / "ed.pub.pem"
            generate_signing_keypair(priv_pem, pub_pem)

            # 1. Structural drift (missing export + unknown core name) fails by default
            bad_triage = tmp_path / "bad_triage.json"
            bad_triage.write_text(
                json.dumps(
                    {
                        "format_version": "1",
                        "original_requirement": "Ledger",
                        "verifiable_core": [
                            {"name": "StaleFn", "summary": "x", "requirement": "old", "rationale": "x"}
                        ],
                        "unprovable_requirements": [],
                    }
                )
            )
            r_fail = build_jvm_bundle(
                [dfy_file],
                out_dir=tmp_path / "b_fail",
                signing_key=priv_pem,
                triage_path=bad_triage,
                dafny_bin=_resolve_dafny(),
            )
            self.assertFalse(r_fail.success)
            self.assertIn("Triage structural drift", r_fail.error or "")

            # 2. allow_triage_drift=True downgrades structural drift to warnings
            r_allow = build_jvm_bundle(
                [dfy_file],
                out_dir=tmp_path / "b_allow",
                signing_key=priv_pem,
                triage_path=bad_triage,
                allow_triage_drift=True,
                dafny_bin=_resolve_dafny(),
            )
            self.assertTrue(r_allow.success, msg=r_allow.error)
            self.assertTrue(any("Triage structural drift" in w for w in r_allow.warnings))
            v_default = verify_bundle(tmp_path / "b_allow", public_key=pub_pem)
            self.assertFalse(v_default.valid)
            v_allow = verify_bundle(tmp_path / "b_allow", public_key=pub_pem, allow_triage_drift=True)
            self.assertTrue(v_allow.valid, msg=v_allow.errors)

            # 3. Valid structure + differing requirement text warns by default, fails with strict_triage=True
            text_drift_triage = tmp_path / "text_drift_triage.json"
            text_drift_triage.write_text(
                json.dumps(
                    {
                        "format_version": "1",
                        "original_requirement": "Ledger",
                        "verifiable_core": [
                            {
                                "name": "PostLedger",
                                "summary": "Ledger transition",
                                "requirement": "InitLedger accepts positive deposits only",
                                "rationale": "Pure",
                            }
                        ],
                        "unprovable_requirements": [],
                    }
                )
            )
            r_warn = build_jvm_bundle(
                [dfy_file],
                out_dir=tmp_path / "b_warn",
                signing_key=priv_pem,
                triage_path=text_drift_triage,
                dafny_bin=_resolve_dafny(),
            )
            self.assertTrue(r_warn.success, msg=r_warn.error)
            self.assertTrue(any("Triage requirement drift" in w for w in r_warn.warnings))

            r_strict = build_jvm_bundle(
                [dfy_file],
                out_dir=tmp_path / "b_strict",
                signing_key=priv_pem,
                triage_path=text_drift_triage,
                strict_triage=True,
                dafny_bin=_resolve_dafny(),
            )
            self.assertFalse(r_strict.success)
            self.assertIn("Triage requirement drift", r_strict.error or "")

            # 4. JAR contract-method verifier flags missing check_method in manifest
            manifest_copy = json.loads((tmp_path / "b_warn" / "witness-manifest.json").read_text())
            manifest_copy["functions"][0]["contracts"]["post_check_method"] = "nonExistentPostChecker"
            jar_errs = _verify_jar_contract_methods(tmp_path / "b_warn" / "code.jar", manifest_copy)
            self.assertTrue(any("nonExistentPostChecker" in e for e in jar_errs))


if __name__ == "__main__":
    unittest.main()
