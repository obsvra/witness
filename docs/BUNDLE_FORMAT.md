# Witness Verified JVM Bundle Specification (`format_version: "1"`)

This specification defines an open, tool-neutral packaging format for distributing **formally verified JVM logic** alongside its machine-readable contracts, purity attestations, and cryptographic provenance.

It builds directly on existing open standards — **Sigstore Bundle v0.3**, **in-toto Statement v1**, **DSSE**, **JSON Schema Draft 2020-12**, and **JVMS §4.4 ClassFile** — so any independent JVM consumer can verify and execute verified functions without proprietary SDKs, source-code compilation on the target host, or tool-specific lock-in.

---

## 1. Overview & Host Archetypes

A **Witness Verified JVM Bundle** decouples formal proof and compilation (Producer) from verification and execution (Consumer). Typical consumers include:

- **Stateless services & rules engines** (pricing, underwriting, billing, policy/entitlement evaluation) requiring pinned, hot-swappable, cryptographically attested domain kernels.
- **Data pipelines & stream/event processors** (Kafka/Flink/Spark workers, discrete-event simulators) that bind pure kernels dynamically from metadata without redeploying the host binary.
- **Constrained / air-gapped JVM runtimes** (containers, desktop bundles, `jpackage` images shipping only a JRE with no `javac`) that must verify provenance and side-effect purity offline before loading untrusted bytecode.

---

## 2. Conformance & Terminology

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** in this document are to be interpreted as described in RFC 2119.

- **Producer**: Any tool that emits a bundle directory conforming to §3–§5 and the normative JSON Schemas.
- **Consumer**: Any JVM host, CLI verifier, or loader that validates a bundle per §6 before executing code inside it.
- **Proven Package**: Bytecode directly compiled from formally verified modules (under `witness/bundle/<snake_name>/` in the reference producer).
- **Bundled Runtime**: Language runtime classes packaged inside `code.jar` and declared in `code_jar.bundled_runtime.package` (e.g., `dafny`).

---

## 3. Directory Layout & JAR Packaging

A conformant bundle is a directory (or archive expanding to a directory) with the following layout:

```text
<bundle-dir>/
  code.jar                # Deterministic JAR (JVM 17+, --release 17) containing proven classes + runtime
  witness-manifest.json   # Versioned JSON manifest validating against witness-manifest.v1.schema.json
  bundle.sigstore.json    # Sigstore Bundle v0.3 JSON wrapping a DSSE Ed25519 envelope over an in-toto Statement v1
  triage.json             # (Optional) Stage 0 unprovable/effectful handoff validating against triage.v1.schema.json
```

Producer requirements for `code.jar`:

- Bytecode **MUST** target JVM 17 or later (`--release 17` or as recorded in `toolchain.java_release`) and execute cleanly on JDK 17–25.
- Proven modules **MUST** be isolated into non-colliding packages (e.g., `witness.bundle.<snake_method_name>`) so multiple verified functions can coexist inside a single `code.jar`.
- The bundled runtime (`package dafny;` in the reference producer) **MUST** be preserved unmodified rather than relocated/shaded, preserving 1:1 correspondence with compiler output. Consumers load each bundle inside an isolated `URLClassLoader` (parented to `ClassLoader.getPlatformClassLoader()`), preventing class-loader conflicts across bundles built with different runtime versions.
- Archive entries **SHOULD** be sorted lexicographically with a fixed timestamp so clean rebuilds yield byte-identical SHA-256 digests (`code.jar` determinism).

---

## 4. Manifest Format (`witness-manifest.json`)

- Normative Schema: [`schemas/witness-manifest.v1.schema.json`](../schemas/witness-manifest.v1.schema.json) (`https://witness.obsvra.com/schemas/witness-manifest.v1.schema.json`, JSON Schema Draft 2020-12).
- Every conformant manifest **MUST** validate against that schema and contain `"format_version": "1"`.

### 4.1 Top-Level Fields

| Field | Type | Requirement | Description |
|---|---|---|---|
| `format_version` | `"1"` | **MUST** | Schema version discriminator. |
| `bundle_name`, `bundle_version` | `string` | **MUST** | Logical identifier and semantic version of the bundle. |
| `witness_version` | `string` | **MUST** | Producer version that generated the bundle. |
| `toolchain` | `object` | **MUST** | `{"dafny", "z3", "toolchain_hash", "java_release"}`. |
| `code_jar` | `object` | **MUST** | `{"filename": "code.jar", "sha256", "size_bytes", "dependencies": [], "bundled_runtime": {"package", "class_count"}}`. |
| `exports` | `array<string>` | **MUST** | Explicit unique list of exported public function names (`["SplitPayment", ...]`), cleanly separating public entrypoints from internal runtime classes. |
| `spec_hash` | `string` | **MUST** | SHA-256 hex digest covering all function specifications in the bundle. |
| `proof_certificate_id` | `string` | **MUST** | SHA-256 binding `(spec_hash, impl_hash, toolchain_hash, code_jar_sha256)`. |
| `triage_file` | `string \| null` | **MUST** | `"triage.json"` when included in the bundle, otherwise `null`. |
| `attestations` | `object` | **MUST** | Bytecode scan attestations (`no_io`, `no_clock`, `no_threads`, `no_random`, `verified_by`, `scanned_classes`, `violations`). |
| `datatypes` | `array` | **MUST** | Algebraic datatype descriptors (`name`, `kind` in `enum\|record\|tagged_sum`, `java_class`, `variants`). |
| `functions` | `array` | **MUST** | One entry per exported function listed in `exports`. |

### 4.2 Function Entry Schema (`functions[]`)

| Field | Description |
|---|---|
| `name`, `source_file` | Exported function name and source basename. |
| `verdict` | Explicit per-function formal verdict (**MUST** equal `"VERIFIED"`). |
| `purity` | `"pure"` (stateless deterministic function) or `"stateful"`. |
| `invocation` | `{"kind": "static", "class": "witness.bundle.<snake>.__default", "method": "<MethodName>"}`. |
| `numeric_semantics` | Exact numeric semantics assumed by the proof (`"BigInteger"`, `"IEEE_double"`, `"BigInteger+IEEE_double"`, `"long"`, or `"none"`). |
| `parameters` | Ordered list of `{"name", "witness_type", "java_type", "range"}`, where `range` is `{"min": int\|null, "max": int\|null}` or `null`. |
| `results` | Ordered list of return slots (`{"name", "witness_type", "java_type", "range"}`). Native multi-return declarations (e.g., `returns (accepted: bool, newBalance: int)`) emit semantic column names (`"accepted"`, `"newBalance"`). |
| `return_shape` | `"void"`, `"single"`, or `"tuple"`. |
| `java_return_type` | Exact JVM return type on `invocation.method` (e.g. `java.math.BigInteger`, `boolean`, `dafny.DafnySequence`, `dafny.Tuple2`). |
| `contracts` | `pre_check_method` (e.g. `"prePostTransaction"`), `post_check_method` (`"postPostTransaction"`), plus `preconditions[]` and `postconditions[]` entries `{"text", "check_method"}` (`check_method` is a public static `boolean` method on `invocation.class`, or `null` if ghost-only). |
| `spec_lock_status` | `"locked"` when backed by a locked specification artifact, otherwise `"inline"`. |
| `locked_spec_hash` | 64-char SHA-256 hex digest of the locked spec when `"locked"`, otherwise `null`. |
| `spec_hash`, `impl_hash` | Per-function 64-char SHA-256 digests of the specification and source implementation. |

### 4.3 Runtime Contract Checkers (`pre*` / `post*`)

- When a function takes top-level `nat` inputs, synthesized `pre*` / `post*` boolean checkers widen those parameters to `int` (`java.math.BigInteger`) and enforce `arg >= 0` explicitly so negative inputs from untyped hosts return `false` cleanly instead of misbehaving.
- Even when a function uses named multi-returns (`return_shape: "tuple"` with semantic names in `results[]`), its `post<Method>` and `post<Method><i>` methods take `(parameters..., dafny.TupleN)` as their parameter signature so every `return_shape: "tuple"` function shares one uniform reflection call convention.

---

## 5. Cryptographic Attestation (`bundle.sigstore.json`)

Signed bundles **MUST** include `bundle.sigstore.json` conforming to **Sigstore Bundle v0.3**:

- Top-level `mediaType`: `"application/vnd.dev.sigstore.bundle.v0.3+json"`.
- `dsseEnvelope.payloadType`: `"application/vnd.in-toto+json"`.
- `dsseEnvelope.signatures[0].sig`: Base64-encoded Ed25519 signature computed over the standard **DSSEv1 Pre-Authentication Encoding (PAE)**:
  `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payloadBytes) + " " + payloadBytes`.
- `dsseEnvelope.payload`: Base64-encoded **in-toto Statement v1** (`_type: "https://in-toto.io/Statement/v1"`, `predicateType: "https://witness.obsvra.com/attestation/bundle/v1"`).
- `subject[]` **MUST** include lowercase SHA-256 digests for `code.jar`, `witness-manifest.json`, and `triage.json` (whenever `triage.json` is present).

---

## 6. Normative Consumer Verification Algorithm

Before loading any class or invoking any method from `code.jar`, a conformant Consumer **MUST** perform the following steps in order, aborting on any failure:

1. **Verify cryptographic attestation**: Using the pinned Ed25519 public key (SPKI PEM), verify `dsseEnvelope.signatures[0].sig` over the `DSSEv1` PAE bytes of the decoded in-toto Statement (`bundle.sigstore.json`). Reject unsigned bundles in production unless a policy flag explicitly overrides trust.
2. **Verify artifact digests**: Confirm `subject[]` in the in-toto Statement contains matching SHA-256 digests for the exact bytes read from `code.jar`, `witness-manifest.json`, and (if `triage_file != null`) `triage.json`. Confirm `manifest.code_jar.sha256` also equals the `code.jar` SHA-256.
3. **Validate manifest & policy**: Confirm `format_version == "1"`, validate `witness-manifest.json` against `witness-manifest.v1.schema.json`, confirm every function in `exports` appears in `functions[]` with `verdict == "VERIFIED"`, and enforce locked-spec policy (`spec_lock_status == "locked"` and expected `locked_spec_hash`) if configured.
4. **Verify purity claims**: Confirm `attestations.no_io`, `no_clock`, `no_threads`, `no_random` are all `true` and `attestations.violations` is empty. Security-sensitive consumers **SHOULD** independently run a constant-pool scan (§7) over `code.jar`.
5. **Isolate class loading**: Load `code.jar` in a dedicated `URLClassLoader` parented to `ClassLoader.getPlatformClassLoader()` (never the host application class loader).
6. **Enforce boundary contracts (optional / recommended)**: For untrusted host inputs, check `contracts.pre_check_method` (and/or declared parameter `range`) before invoking `invocation.method`, and check `contracts.post_check_method` if runtime self-checking is enabled.

### Minimal Pure JDK 17–25 Reference Verification Snippet

```java
String paePrefix = "DSSEv1 " + payloadType.getBytes(UTF_8).length
    + " " + payloadType + " " + payloadBytes.length + " ";
byte[] pre = paePrefix.getBytes(UTF_8);
byte[] pae = new byte[pre.length + payloadBytes.length];
System.arraycopy(pre, 0, pae, 0, pre.length);
System.arraycopy(payloadBytes, 0, pae, pre.length, payloadBytes.length);

Signature sig = Signature.getInstance("Ed25519");
sig.initVerify(pinnedPublicKey);
sig.update(pae);
if (!sig.verify(Base64.getDecoder().decode(dsseSigB64))) {
  throw new SecurityException("Invalid Sigstore DSSE Ed25519 signature");
}

try (URLClassLoader loader = new URLClassLoader(
    new URL[]{codeJarPath.toUri().toURL()},
    ClassLoader.getPlatformClassLoader())) {
  Class<?> cls = Class.forName(invocationClass, true, loader);
  // Look up invocation.method, contracts.pre_check_method, and contracts.post_check_method.
}
```

---

## 7. Bytecode Purity Profile

Prior to signing, producers parse the JVMS §4.4 constant pool of every `.class` entry in `code.jar`. Verification uses a **two-tier purity profile** reflecting the distinction between proven bytecode and compiler runtime support:

- **All classes in `code.jar`** (both proven packages and `code_jar.bundled_runtime.package`) **MUST NOT** reference:
  - File/network/process I/O: `java/io/File`, `java/io/RandomAccessFile`, `java/nio/file/*`, `java/nio/channels/*`, `java/net/*`, `javax/net/*`, `java/lang/Process`, `java/lang/ProcessBuilder`, `java/lang/Runtime`
  - Clocks & environment: `java/time/{Clock,Instant,LocalDate,LocalTime,LocalDateTime,ZonedDateTime,OffsetDateTime}`, `java/util/{Date,Calendar,Timer}`, `System.currentTimeMillis`, `System.nanoTime`, `System.getenv`
  - Concurrency: `java/lang/Thread`, `java/util/concurrent/*`
  - Randomness & memory escape: `java/util/Random`, `java/security/SecureRandom`, `java/util/SplittableRandom`, `Math.random`, `UUID.randomUUID`, `sun/misc/Unsafe`, `jdk/internal/misc/Unsafe`
- **Proven packages** (classes outside `code_jar.bundled_runtime.package`, e.g., `witness/bundle/*`) **ADDITIONALLY MUST NOT** reference `java/io/*`, `java/lang/reflect/*`, `System.out`, `System.err`, or `System.exit`. Standard compiler runtime helpers in `code_jar.bundled_runtime.package` (such as Dafny's `Helpers.toString`, generic `Array` allocation, or `Helpers.exit`) remain permitted inside the isolated runtime package alone so `code.jar` stays unmodified relative to the compiler output.

---

## 8. Optional Triage Handoff (`triage.json`)

- Normative Schema: [`schemas/triage.v1.schema.json`](../schemas/triage.v1.schema.json) (`https://witness.obsvra.com/schemas/triage.v1.schema.json`).

When present, `triage.json` documents requirements outside the pure verifiable core (I/O, persistence, clocks, external calls) alongside `boundary_contract` notes. Consumers **MAY** surface these entries for integration test plans, runtime monitors, observability checks, or stochastic simulation studies.

---

## 9. Versioning & Forward Compatibility

- `format_version` is `"1"` for this specification.
- Minor schema evolution within `"1"` is strictly **additive** (new optional fields only). Existing field semantics, hashes, and signature encodings **MUST NOT** change under `"1"`.
- Conformant consumers **MUST** ignore unrecognized fields in `witness-manifest.json`, `bundle.sigstore.json`, and `triage.json`.
- Breaking structural changes **MUST** increment `format_version` to `"2"` (with a corresponding schema URI).

---

## 10. Conformance Test Checklist & Reference Producer

### 10.1 Conformance Checklist for Third-Party Consumers

An independent importer/loader implementation should verify at least these positive and negative cases:

1. **Positive — Signature & Hashes**: Valid `bundle.sigstore.json` + matching SHA-256 subjects + valid `witness-manifest.json` against `v1` schema.
2. **Positive — Scalar, Sequence & Named Tuple Invocation**: Reflectively invoke exported functions covering `java.math.BigInteger`, `dafny.DafnySequence`, and named `dafny.TupleN` returns via metadata alone, verifying `pre*` accepts valid inputs and `post*` returns `true` on returned results (including arbitrary-precision integers $> 2^{63}-1$).
3. **Negative — 1-Bit Tamper**: Flipping a single byte in `code.jar`, `witness-manifest.json`, or `triage.json` **MUST** fail Step 1 or Step 2 before class loading.
4. **Negative — Wrong Key**: Verifying with an untrusted public key **MUST** fail Step 1.
5. **Negative — Corrupted Postcondition**: Passing a mutated result to `post<Method>` **MUST** return `false`.

### 10.2 Reference Producer (`witness` CLI)

```bash
# 1. Generate an Ed25519 keypair (PKCS#8 private + X.509 SPKI public PEM)
witness keygen --out-private signing.pem --out-public signing.pub.pem

# 2. Emit a signed, deterministically compiled JVM bundle
witness bundle src/split_payment.dfy src/apply_fee_cap.dfy src/post_transaction.dfy \
  --out dist/bundles/payments \
  --name payments-core \
  --version 0.1.0 \
  --signing-key signing.pem \
  --require-locked-specs \
  [--triage triage.json]

# 3. Verify via Witness reference verifier
witness bundle-verify dist/bundles/payments --public-key signing.pub.pem

# 4. Or verify offline via standard Sigstore `cosign` (CI-tested in this repository)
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
