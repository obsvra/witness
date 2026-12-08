# Witness Verified JVM Bundle Format (`format_version: "1"`)

A **Witness Verified JVM Bundle** packages unmodified Dafny-compiled JVM bytecode alongside a machine-readable contract manifest, deterministic purity attestations, a cryptographic signature, and optional Stage 0 unprovable-requirement metadata so downstream JVM applications can load, verify, and execute proven functions inside an isolated `ClassLoader` **without shipping `javac`, Dafny, or per-function wrapper codegen on the target runtime**.

---

## 1. Directory Layout

```text
<bundle-dir>/
  code.jar                # Deterministic ZIP/JAR of unmodified Dafny-compiled JVM classes + dafny/ runtime
  witness-manifest.json   # Versioned JSON schema describing signatures, contracts, ranges, & hashes
  code.jar.sig            # Ed25519 signature over canonical SHA-256 digests of code.jar & witness-manifest.json
  triage.json             # (Optional) Stage 0 unprovable / effectful requirements carried from `witness triage --out`
```

---

## 2. Producing & Verifying Bundles

```bash
# 1. Generate a signing keypair (PKCS#8 private + X.509 SPKI public PEM)
witness keygen --out-private signing.pem --out-public signing.pub.pem

# 2. Bundle one or more proven .dfy files (or read all targets from witness.toml via --manifest)
witness bundle src/split_payment.dfy src/post_transaction.dfy \
  --out dist/bundles/payments \
  --name payments-core \
  --version 0.1.0 \
  --signing-key signing.pem \
  [--triage triage.json]

# 3. Verify hashes, bytecode purity scan, and Ed25519 signature
witness bundle-verify dist/bundles/payments --public-key signing.pub.pem
```

*(Pass `--allow-unsigned` during local iteration if no signing key is provided; signed release bundles omit `--allow-unsigned`.)*

---

## 3. `code.jar` Packaging & Class Isolation

- Compiled from unmodified Dafny `dafny translate java --enforce-determinism --include-runtime` output using `--release 17` (runs on any JVM 17–25 runtime).
- Each input `.dfy` module's `_System` package is relocated into `witness.bundle.<snake_method_name>` so multiple functions packaged together — or multiple bundles loaded in the same JVM — never collide on `_System.__default`.
- The generated Dafny Java runtime (`dafny/*`) is bundled verbatim inside `code.jar`; zero external JAR dependencies are required beyond the JDK standard library.
- ZIP entries are sorted with fixed timestamps (`2026-01-01T00:00:00`) so `code.jar` produces identical SHA-256 digests across deterministic rebuilds.

---

## 4. `witness-manifest.json` (Schema v1)

Top-level fields:

| Field | Type | Description |
|---|---|---|
| `format_version` | `"1"` | Bundle format schema version. |
| `bundle_name` | `string` | Logical bundle name. |
| `bundle_version` | `string` | Semver or release string for the bundle. |
| `witness_version` | `string` | Witness version that emitted the bundle. |
| `toolchain` | `object` | `{"dafny", "z3", "toolchain_hash", "java_release"}`. |
| `code_jar` | `object` | `{"filename": "code.jar", "sha256": "...", "size_bytes": ...}`. |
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
| `purity` | `"pure"` (stateless pure function). |
| `invocation` | `{"kind": "static", "class": "witness.bundle.<snake>.__default", "method": "<MethodName>"}`. |
| `numeric_semantics` | Exact numeric semantics assumed by the proof (`"BigInteger"`, `"IEEE_double"`, `"BigInteger+IEEE_double"`, or `"none"`). |
| `parameters` | Ordered list of `{"name", "witness_type", "java_type", "range"}` (`range` is `{"min": int\|null, "max": int\|null}` or `null`). |
| `results` | Ordered list of return slots (`{"name", "witness_type", "java_type", "range"}`), handling single returns and tuple/multi-out slots cleanly. |
| `return_shape` | `"void"`, `"single"`, or `"tuple"`. |
| `java_return_type` | Exact JVM return type on the static target method (e.g. `dafny.DafnySequence`, `dafny.Tuple2`, `java.math.BigInteger`, `boolean`). |
| `contracts` | `pre_check_method` (e.g. `"preSplitPayment"`), `post_check_method` (`"postSplitPayment"`), plus `preconditions[]` and `postconditions[]` with `{"text", "check_method"}` (`check_method` is a public static `boolean` method on `invocation.class`, or `null` if a clause is ghost-only). |
| `spec_hash`, `impl_hash` | Per-function SHA-256 hashes of the spec/lockfile and `.dfy` source. |

Note on `nat` parameters in contract checkers: synthesized `pre_*` and `post_*` Dafny checkers widen top-level `nat` arguments to `int` and explicitly guard `arg >= 0` inside the boolean expression so untrusted negative Java `BigInteger` values return `false` cleanly.

---

## 5. Bytecode Purity Attestations (`attestations`)

Before `witness-manifest.json` or `code.jar.sig` is written, Witness parses the JVMS §4.4 constant pool of every `.class` entry inside `code.jar` (`scan_jar_bytecode`):

- `no_io`: Zero file, socket, HTTP, process, or stdout/stderr I/O references in proven classes (`witness/bundle/*`), and zero file/network/process I/O anywhere in the bundled `dafny/*` runtime.
- `no_clock`: Zero references to `java.time.*`, `java.util.Date`, `Calendar`, `System.currentTimeMillis`, or `System.nanoTime`.
- `no_threads`: Zero references to `Thread`, `java.util.concurrent.*`, or `Timer`.
- `no_random`: Zero references to `Random`, `SecureRandom`, `SplittableRandom`, `Math.random`, or `UUID.randomUUID`.
- Also blocks `Unsafe` across the entire JAR and blocks reflection (`java/lang/reflect/*`) inside proven classes.

Any violation fails bundle emission immediately.

---

## 6. Signature Verification (`code.jar.sig`, Pure JDK 17–25)

`code.jar.sig` stores an **Ed25519** signature over the UTF-8 canonical digest block:

```text
witness-bundle-v1
code.jar:<lowercase-hex-sha256-of-code.jar>
witness-manifest.json:<lowercase-hex-sha256-of-witness-manifest.json-bytes>
```

Consumers verify `code.jar.sig` against a pinned X.509 SPKI public key using built-in JDK 17+ cryptography — zero external dependencies:

```java
byte[] spkiBytes = Base64.getDecoder().decode(pinnedPublicKeySpkiB64);
PublicKey pub = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spkiBytes));

byte[] payload = (
    "witness-bundle-v1\n" +
    "code.jar:" + codeJarSha256 + "\n" +
    "witness-manifest.json:" + manifestSha256 + "\n"
).getBytes(StandardCharsets.UTF_8);

Signature sig = Signature.getInstance("Ed25519");
sig.initVerify(pub);
sig.update(payload);
if (!sig.verify(Base64.getDecoder().decode(signatureB64))) {
  throw new SecurityException("Witness bundle signature invalid");
}

// Load code.jar in an isolated ClassLoader parented only to the platform loader:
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

Downstream hosts can inspect `unprovable_requirements` to attach runtime assertions, telemetry, or experimental checks to the shell boundaries Witness intentionally excluded from mathematical proof.
