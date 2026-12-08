# Witness Verified JVM Bundle Format (`format_version: "1"`)

A **Witness Verified JVM Bundle** packages unmodified Dafny-compiled JVM bytecode alongside a machine-readable contract manifest, deterministic purity attestations, a **Sigstore Bundle v0.3** cryptographic attestation over every bundle artifact, and optional Stage 0 triage metadata so downstream JVM applications can load, verify, and execute proven functions inside an isolated `ClassLoader` **without shipping `javac`, Dafny, or per-function wrapper codegen on the target runtime**.

---

## 1. Directory Layout

```text
<bundle-dir>/
  code.jar                # Deterministic ZIP/JAR of unmodified Dafny-compiled JVM classes + dafny/ runtime
  witness-manifest.json   # Versioned JSON schema describing exports, verdicts, locks, contracts, ranges, & hashes
  bundle.sigstore.json    # Sigstore Bundle v0.3 JSON (DSSE Ed25519 over an in-toto Statement v1 covering code.jar, witness-manifest.json, & triage.json)
  triage.json             # (Optional) Stage 0 unprovable / effectful requirements carried from `witness triage --out`
```

---

## 2. Producing & Verifying Bundles

```bash
# 1. Generate an Ed25519 signing keypair (PKCS#8 private + X.509 SPKI public PEM)
witness keygen --out-private signing.pem --out-public signing.pub.pem

# 2. Bundle one or more proven .dfy files (or read all targets from witness.toml via --manifest)
witness bundle src/split_payment.dfy src/apply_fee_cap.dfy src/post_transaction.dfy \
  --out dist/bundles/payments \
  --name payments-core \
  --version 0.1.0 \
  --signing-key signing.pem \
  [--require-locked-specs] \
  [--triage triage.json]

# 3. Verify hashes, bytecode purity scan, in-toto subjects, and Ed25519 DSSE signature via Witness:
witness bundle-verify dist/bundles/payments --public-key signing.pub.pem

# 4. Or verify offline using standard Sigstore `cosign` on BOTH code.jar and witness-manifest.json:
cosign verify-blob-attestation dist/bundles/payments/code.jar \
  --bundle dist/bundles/payments/bundle.sigstore.json \
  --key signing.pub.pem \
  --new-bundle-format \
  --insecure-ignore-tlog \
  --type https://witness.obsvra.com/attestation/bundle/v1

cosign verify-blob-attestation dist/bundles/payments/witness-manifest.json \
  --bundle dist/bundles/payments/bundle.sigstore.json \
  --key signing.pub.pem \
  --new-bundle-format \
  --insecure-ignore-tlog \
  --type https://witness.obsvra.com/attestation/bundle/v1
```

*(Pass `--allow-unsigned` during local iteration if no signing key is provided; signed release bundles omit `--allow-unsigned`, and `--require-locked-specs` enforces that every bundled `.dfy` has a matching `specs/<Method>.locked.json`.)*

---

## 3. `code.jar` Packaging & Class Isolation

- Compiled from unmodified Dafny `dafny translate java --enforce-determinism --include-runtime` output using `--release 17` (runs on any JVM 17–25 runtime).
- Each input `.dfy` module's `_System` package is relocated into `witness.bundle.<snake_method_name>` so multiple functions packaged together never collide on `_System.__default`.
- The bundled Dafny Java runtime keeps **`package dafny;` unchanged** inside `code.jar` (`code_jar.bundled_runtime` records its package and class count; `code_jar.dependencies` is `[]`). Consumers loading bundles in an isolated `URLClassLoader` (parented to `ClassLoader.getPlatformClassLoader()`) get full isolation even if different bundles come from different Dafny versions.
- ZIP entries are sorted with fixed timestamps (`2026-01-01T00:00:00`) so `code.jar` produces identical SHA-256 digests across deterministic rebuilds.

---

## 4. `witness-manifest.json` (Schema v1)

Top-level fields:

| Field | Type | Description |
|---|---|---|
| `format_version` | `"1"` | Bundle format schema version. |
| `bundle_name`, `bundle_version` | `string` | Logical bundle name and version. |
| `witness_version` | `string` | Witness version that emitted the bundle. |
| `toolchain` | `object` | `{"dafny", "z3", "toolchain_hash", "java_release"}`. |
| `code_jar` | `object` | `{"filename": "code.jar", "sha256": "...", "size_bytes": ..., "dependencies": [], "bundled_runtime": {"package": "dafny", "class_count": ...}}`. |
| `exports` | `array<string>` | Explicit list of exported public function names (`["SplitPayment", ...]`), distinguishing public entrypoints from internal runtime classes. |
| `spec_hash` | `string` | SHA-256 across all locked/canonical specs in the bundle. |
| `proof_certificate_id` | `string` | SHA-256 binding `(spec_hash, impl_hash, toolchain_hash, code_jar_sha256)`. |
| `triage_file` | `string \| null` | `"triage.json"` when present, otherwise `null`. |
| `attestations` | `object` | Purity & bytecode scan results (see §5). |
| `datatypes` | `array` | Algebraic datatype descriptors (`kind`, `java_class`, `variants`, factories, predicates, accessors). |
| `functions` | `array` | One entry per exported function (see below). |

### Function Entry Schema (`functions[]`)

| Field | Description |
|---|---|
| `name`, `source_file` | Primary Dafny method name and `.dfy` source basename. |
| `verdict` | Explicit per-function prover verdict (`"VERIFIED"`). |
| `purity` | `"pure"` (stateless pure function). |
| `invocation` | `{"kind": "static", "class": "witness.bundle.<snake>.__default", "method": "<MethodName>"}`. |
| `numeric_semantics` | Exact numeric semantics assumed by the proof (`"BigInteger"`, `"IEEE_double"`, `"BigInteger+IEEE_double"`, or `"none"`). |
| `parameters` | Ordered list of `{"name", "witness_type", "java_type", "range"}` (`range` is `{"min": int\|null, "max": int\|null}` or `null`). |
| `results` | Ordered list of return slots (`{"name", "witness_type", "java_type", "range"}`). Native Dafny multi-return signatures (`returns (accepted: bool, newBalance: int)`) emit each return slot with its declared name (`"accepted"`, `"newBalance"`). |
| `return_shape` | `"void"`, `"single"`, or `"tuple"`. |
| `java_return_type` | Exact JVM return type on the static target method (e.g. `dafny.DafnySequence`, `dafny.Tuple2`, `java.math.BigInteger`, `boolean`). Note: even when a method uses named Dafny multi-returns, `post<Method>` takes `(parameters..., dafny.TupleN)`. |
| `contracts` | `pre_check_method` (e.g. `"preSplitPayment"`), `post_check_method` (`"postSplitPayment"`), plus `preconditions[]` and `postconditions[]` with `{"text", "check_method"}` (`check_method` is a public static `boolean` method on `invocation.class`, or `null` if ghost-only). |
| `spec_lock_status` | `"locked"` when backed by `specs/<Method>.locked.json`, otherwise `"inline"`. |
| `locked_spec_hash` | SHA-256 of `specs/<Method>.locked.json` when locked, otherwise `null`. |
| `spec_hash`, `impl_hash` | Per-function SHA-256 hashes of the canonical/locked spec and `.dfy` source. |

Note on `nat` parameters in contract checkers: synthesized `pre*` and `post*` Dafny checkers widen top-level `nat` arguments to `int` and explicitly guard `arg >= 0` inside the boolean expression so untrusted negative Java `BigInteger` values return `false` cleanly.

---

## 5. Bytecode Purity Attestations (`attestations`)

Before `witness-manifest.json` or `bundle.sigstore.json` is written, Witness parses the JVMS §4.4 constant pool of every `.class` entry inside `code.jar` (`scan_jar_bytecode`):

- `no_io`: Zero file, socket, HTTP, process, or stdout/stderr I/O references in proven classes (`witness/bundle/*`), and zero file/network/process I/O anywhere in the bundled `dafny/*` runtime.
- `no_clock`: Zero references to `java.time.*`, `java.util.Date`, `Calendar`, `System.currentTimeMillis`, or `System.nanoTime`.
- `no_threads`: Zero references to `Thread`, `java.util.concurrent.*`, or `Timer`.
- `no_random`: Zero references to `Random`, `SecureRandom`, `SplittableRandom`, `Math.random`, or `UUID.randomUUID`.
- Also blocks `Unsafe` across the entire JAR and blocks reflection (`java/lang/reflect/*`) inside proven classes.

Any violation fails bundle emission immediately.

---

## 6. Signature Verification (`bundle.sigstore.json`, `cosign` & Pure JDK 17–25)

`bundle.sigstore.json` uses standard **Sigstore Bundle v0.3** (`mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json"`), wrapping a DSSE envelope (`payloadType: "application/vnd.in-toto+json"`) over an **in-toto Statement v1** (`predicateType: "https://witness.obsvra.com/attestation/bundle/v1"`) whose `subject[]` array lists SHA-256 digests for `code.jar`, `witness-manifest.json`, and optional `triage.json`.

- **Standard CLI verification:** `cosign verify-blob-attestation` (v2/v3 with `--new-bundle-format --key <pub.pem> --insecure-ignore-tlog --type https://witness.obsvra.com/attestation/bundle/v1`).
- **Zero-dependency JDK 17–25 verification:** Consumers verify the DSSE Ed25519 signature over `DSSEv1` Pre-Authentication Encoding (`"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload`) using only built-in `KeyFactory.getInstance("Ed25519")` + `Signature.getInstance("Ed25519")`, check that `subject[]` SHA-256 digests match both `code.jar` and `witness-manifest.json`, and load `code.jar` via an isolated `URLClassLoader`:

```java
String paePrefix = "DSSEv1 " + payloadType.getBytes(UTF_8).length + " " + payloadType + " " + payloadBytes.length + " ";
byte[] pre = paePrefix.getBytes(UTF_8);
byte[] pae = new byte[pre.length + payloadBytes.length];
System.arraycopy(pre, 0, pae, 0, pre.length);
System.arraycopy(payloadBytes, 0, pae, pre.length, payloadBytes.length);

Signature sig = Signature.getInstance("Ed25519");
sig.initVerify(pinnedPublicKey);
sig.update(pae);
if (!sig.verify(Base64.getDecoder().decode(dsseSigB64))) {
  throw new SecurityException("Witness Sigstore DSSE signature invalid");
}

try (URLClassLoader loader = new URLClassLoader(
    new URL[]{codeJarPath.toUri().toURL()},
    ClassLoader.getPlatformClassLoader())) {
  Class<?> cls = Class.forName("witness.bundle.split_payment.__default", true, loader);
  // Invoke contract checkers & verified function dynamically per witness-manifest.json...
}
```

---

## 7. Optional `triage.json`

Generated by `witness triage "<requirement>" --out triage.json` and optionally copied into the bundle via `witness bundle --triage triage.json`:

```json
{
  "format_version": "1",
  "original_requirement": "...",
  "verifiable_core": [
    {"name": "...", "summary": "...", "requirement": "...", "rationale": "..."}
  ],
  "unprovable_requirements": [
    {"name": "...", "summary": "...", "boundary_contract": "...", "rationale": "..."}
  ]
}
```
