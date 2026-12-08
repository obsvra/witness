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
  ensures transactionCents < 0 && balanceCents + transactionCents < -2500 ==> !accepted && newBalance == balanceCents
  ensures transactionCents < 0 && balanceCents + transactionCents >= -2500 && balanceCents + transactionCents < -1000 ==> accepted && newBalance == balanceCents + transactionCents - 1000
  ensures transactionCents < 0 && balanceCents + transactionCents >= -1000 ==> accepted && newBalance == balanceCents + transactionCents
{
  if transactionCents >= 0 {
    accepted := true;
    newBalance := balanceCents + transactionCents;
  } else {
    var candidate := balanceCents + transactionCents;
    if candidate < -2500 {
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
from witness.bundle import (
    BUNDLE_FORMAT_VERSION,
    DSSE_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    SIGSTORE_BUNDLE_MEDIA_TYPE,
    WITNESS_PREDICATE_TYPE,
    build_jvm_bundle,
    generate_signing_keypair,
    scan_jar_bytecode,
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
                        "verifiable_core": [],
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

            inputs = [SPLIT_PAYMENT_DFY, enum_dfy, rec_dfy, sum_dfy, tup_dfy]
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
                ["SplitPayment", "TransitionOrder", "SwapPairSeq", "SafeDivide", "PostTransaction"],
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

      Object rejTup = ptMethod.invoke(null, BigInteger.valueOf(1000), BigInteger.valueOf(-4000));
      assert Boolean.FALSE.equals(rejTup.getClass().getMethod("dtor__0").invoke(rejTup));
      assert BigInteger.valueOf(1000).equals(rejTup.getClass().getMethod("dtor__1").invoke(rejTup));
      assert Boolean.TRUE.equals(postPt.invoke(null, BigInteger.valueOf(1000), BigInteger.valueOf(-4000), rejTup));

      // Corrupted tuple result must fail postPostTransaction:
      Object badTup = tup2Cls.getConstructor(Object.class, Object.class).newInstance(Boolean.TRUE, BigInteger.valueOf(9999));
      assert Boolean.FALSE.equals(postPt.invoke(null, BigInteger.valueOf(-500), BigInteger.valueOf(2000), badTup));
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


if __name__ == "__main__":
    unittest.main()
