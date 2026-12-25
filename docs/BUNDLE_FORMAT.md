# Witness Verified Bundle & Provenance Specification (`format_version: "1"`)

This specification defines an open, tool-neutral packaging and provenance standard for **formally verified software artifacts**:

1. **Verified Managed Runtime Bundles** (`witness bundle --runtime jvm|dotnet`): unmodified Dafny-compiled bytecode (`code.jar` for JVM 17–25 or `code.dll` for .NET 8+) paired with a machine-readable contract manifest (`witness-manifest.json`), static purity attestations, a **Sigstore Bundle v0.3** cryptographic attestation (`bundle.sigstore.json`), and optional `triage.json`.
2. **Universal Build Provenance Attestations** (`witness build --signing-key`): lightweight Sigstore v0.3 in-toto provenance attestations for all 7 `witness build` language targets (`py`, `js`, `ts`, `go`, `cs`, `rs`, `java`).

It builds directly on existing open standards — **Sigstore Bundle v0.3**, **in-toto Statement v1**, **DSSE**, **JSON Schema Draft 2020-12**, **JVMS §4.4 ClassFile**, and **ECMA-335 PE/CLI Metadata** — so any independent host can verify provenance and execute verified code offline without proprietary SDKs or target-side compilers.

---

## 1. Overview & Host Archetypes

- **Stateless services & rules engines** (pricing, underwriting, billing, policy/entitlement evaluation) requiring pinned, hot-swappable, cryptographically attested domain kernels.
- **Data pipelines & stream/event processors** (Kafka/Flink/Spark, discrete-event simulators) that bind pure kernels dynamically from metadata without redeploying the host binary.
- **Constrained / air-gapped runtimes** (containers, `jpackage` JRE images, single-file `.NET` deployments) that must verify provenance and side-effect purity offline before loading code inside an isolated loader (`URLClassLoader` on JVM, collectible `AssemblyLoadContext` on .NET).

---

## 2. Conformance & Terminology

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** in this document are to be interpreted as described in RFC 2119.

- **Producer**: Any tool emitting bundles or build attestations conforming to §3–§6 and the normative Draft 2020-12 JSON Schemas.
- **Consumer**: Any host, CLI verifier, or runtime loader validating artifacts per §6 before executing code.
- **Proven Package / Namespace**: Code compiled directly from formally verified modules (`witness.bundle.<snake_name>` on JVM; `Witness.Bundle.<PascalName>` on .NET).
- **Bundled Runtime**: Compiler runtime support embedded alongside proven code (`dafny` package on JVM; `Dafny` / `_System` namespaces on .NET).

---

## 3. Bundle Directory Layouts & Determinism

```text
<bundle-dir>/
  code.jar | code.dll     # Deterministic JVM 17+ JAR (--runtime jvm) or net8.0 DLL (--runtime dotnet)
  witness-manifest.json   # Versioned JSON manifest validating against v1 JSON Schema
  bundle.sigstore.json    # Sigstore Bundle v0.3 JSON (DSSE signature over an in-toto Statement v1)
  triage.json             # (Optional) Stage 0 unprovable/effectful handoff validating against triage.v1.schema.json
```

Producer requirements:

- **JVM (`--runtime jvm`, default)**: `code.jar` **MUST** target JVM 17+ (`--release 17`), isolate proven `_System` classes per input under `witness.bundle.<snake_method_name>`, preserve **`package dafny;` unmodified** inside the JAR, and sort ZIP entries with fixed timestamps for byte-identical SHA-256 rebuilds.
- **.NET (`--runtime dotnet`)**: `code.dll` **MUST** target `net8.0` (`--runtime dotnet`), isolate proven `_module` code per input under `Witness.Bundle.<PascalMethodName>`, embed the Dafny C# runtime (`Dafny` / `_System` namespaces) once without modifying semantics, and compile deterministically (`<Deterministic>true</Deterministic>`, `<ContinuousIntegrationBuild>true</ContinuousIntegrationBuild>`, `<DebugType>none</DebugType>`, `<PathMap>`).
- **Isolation**: Consumers load bundles into an isolated loader (`URLClassLoader` parented to `ClassLoader.getPlatformClassLoader()` on JVM; isolated/collectible `AssemblyLoadContext` on .NET), avoiding class/assembly version collisions across multiple bundles.

---

## 4. Manifest Formats (`witness-manifest.json`)

- **JVM Manifest Schema**: [`schemas/witness-manifest.v1.schema.json`](../schemas/witness-manifest.v1.schema.json) (`https://witness.obsvra.com/schemas/witness-manifest.v1.schema.json`)
- **.NET Manifest Schema**: [`schemas/witness-dotnet-manifest.v1.schema.json`](../schemas/witness-dotnet-manifest.v1.schema.json) (`https://witness.obsvra.com/schemas/witness-dotnet-manifest.v1.schema.json`)

### 4.1 Top-Level Fields

| Field | Runtime | Description |
|---|---|---|
| `format_version` | Both | `"1"` (`const`). |
| `runtime` | `.NET` (opt. JVM) | `"dotnet"` for `.NET` bundles (omitted or `"jvm"` for JVM). |
| `bundle_name`, `bundle_version`, `witness_version` | Both | Logical bundle metadata and producer version. |
| `toolchain` | Both | JVM: `{"dafny", "z3", "toolchain_hash", "java_release"}`. `.NET`: `{"dafny", "z3", "toolchain_hash", "dotnet_tfm"}`. |
| `trusted_computing_base` | Both (optional in v1) | Structured TCB metadata (`schema_version`, `verifier` with `binary_fingerprint`, `gates_enforced`, `target_runtime`, `integer_boundary`, `wrapper_shims`, and `not_in_tcb`). Also included in signed DSSE bundle predicates and build provenance attestations. |
| `code_jar` / `code_dll` | JVM / `.NET` | Artifact filename, 64-hex `sha256`, `size_bytes`, `dependencies: []`, and `bundled_runtime` metadata. |
| `exports` | Both | Explicit unique list of exported public function names, distinguishing public entrypoints from bundled runtime types. |
| `spec_hash`, `proof_certificate_id` | Both | Specification digest and SHA-256 binding `(spec_hash, impl_hash, toolchain_hash, code_sha256)`. |
| `triage_file` | Both | `"triage.json"` when present, otherwise `null`. |
| `clarified_requirement_file` | Both (optional in v1) | `"clarified-requirement.json"` when present, otherwise `null`. Explicitly labeled human-edited draft (`is_proven: false`). |
| `attestations` | Both | Purity scan verdict flags (`no_io`, `no_clock`, `no_threads`, `no_random`, `verified_by`, `scanned_classes` or `scanned_types`, `violations`). |
| `datatypes` | Both | Algebraic datatype descriptors (`name`, `kind` in `enum\|record\|tagged_sum`, `java_class` or `clr_type`, `variants`). |
| `functions` | Both | One entry per exported function listed in `exports`. |

### 4.2 Function Entry Differences & Contract Checkers

- Each `functions[]` entry carries `verdict: "VERIFIED"`, `purity: "pure" | "stateful"`, `numeric_semantics`, `parameters[]`, `results[]`, `contracts`, `spec_lock_status` (`"locked" | "inline"`), `locked_spec_hash`, `spec_hash`, and `impl_hash`.
- Type & invocation metadata match the runtime:
  - **JVM**: `invocation.class` + `java_type` / `java_return_type`; `return_shape` is `"void"`, `"single"`, or `"tuple"` (`dafny.TupleN`), and `post<Method>` takes `(parameters..., dafny.TupleN)` even for named multi-returns (`results[]` keeps semantic names such as `accepted`, `newBalance`).
  - **.NET**: `invocation.type` + `clr_type` / `clr_return_type` (`System.Numerics.BigInteger`, `System.Boolean`, `Dafny.ISequence`, etc.); native Dafny multi-return methods (`returns (accepted: bool, newBalance: int)`) map to CLR `out` parameters (`return_shape: "out_params"`, `clr_return_type: "System.Void"`), and `post<Method>` takes `(parameters..., out_results...)` flat so the consumer's `object[]` reflection array passes straight into `post<Method>` cleanly.
- Synthesized `pre*` / `post*` boolean checkers widen top-level `nat` arguments to `int` (`BigInteger`) and explicitly guard `arg >= 0` so negative inputs from untyped hosts return `false`. `post<Method>` encodes `(preconditions) ==> (postconditions)`: it returns `true` when preconditions fail (matching Dafny's `ensures` semantics), and hosts wanting the narrower obligation compute `pre && post`. Producers mechanically verify via Dafny/Z3 that `post<Method>` encodes every clause listed in `contracts.postconditions[]`, and bundle verification checks that every declared `check_method` is present in `code.jar`.

### 4.3 Stateful Functions (`invocation.kind: "state_passing"`)

Stateful verified kernels pass an immutable state datatype by value (`(state: LedgerState, ...) -> (nextState: LedgerState, ...)`), avoiding mutable heap framing and deep `__copy()` helpers while keeping contract checkers identical to pure functions:

- `purity` is `"stateful"`, and `invocation.kind` is `"state_passing"` with:
  - `state_type`: qualified JVM class or CLR type name of the state datatype (`witness.bundle.post_ledger.LedgerState`). Multiple functions in the same bundle **MAY** share the same `state_type`.
  - `state_parameter` and `state_result`: names of the slots inside `parameters[]` and `results[]` carrying the state value.
  - `initializer`: `{"class" | "type", "method", "parameters", "pre_check_method", "post_check_method"}` describing the verified static constructor/initializer method (`InitLedger`).
- **Conformant Consumer Lifecycle**:
  1. **Initialize state (once per key / instance)**: Validate init inputs against `initializer.parameters[].range`, invoke `initializer.pre_check_method(initArgs...)`, invoke `initializer.method(initArgs...)`, and verify `initializer.post_check_method(initArgs..., initialState)`. Store the immutable reference with no copying needed.
  2. **Execute step**: `state_parameter` is supplied automatically from the held state reference (never an external input column); remaining inputs are checked against `parameters[].range`, then `contracts.pre_check_method(state, args...)`. If precondition checks fail, skip the call and leave the held state unchanged.
  3. **Update & return outputs**: Invoke `invocation.method(state, args...)`, verify `contracts.post_check_method(state, args..., rawReturn)`, extract `state_result` as the new held state reference, and expose all non-`state_result` entries in `results[]` as output values. When `state_result` is the sole return value (`return_shape: "single"`), there are no extra value columns beyond contract check flags. State datatype fields (`dtor_*`) are always described in `datatypes[]` for optional inspection or checkpointing.

---

## 5. Cryptographic Attestations & Build Provenance (`Sigstore v0.3`)

Both bundle signatures (`bundle.sigstore.json`) and build provenance attestations (`witness build --signing-key`) use **Sigstore Bundle v0.3** (`mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json"`), wrapping a DSSE envelope (`payloadType: "application/vnd.in-toto+json"`) over an **in-toto Statement v1** (`_type: "https://in-toto.io/Statement/v1"`):

- **Bundle attestation** (`predicateType: "https://witness.obsvra.com/attestation/bundle/v1"`): `subject[]` lists SHA-256 digests for `code.jar` (or `code.dll`), `witness-manifest.json`, and optional `triage.json`.
- **Build provenance attestation** (`predicateType: "https://witness.obsvra.com/attestation/build/v1"`, schema [`schemas/witness-build-attestation.v1.schema.json`](../schemas/witness-build-attestation.v1.schema.json)): `subject[]` lists every regular file emitted by `witness build` (relative POSIX path -> SHA-256), and `predicate` pins `target`, `method_name`, `verdict: "VERIFIED"`, `spec_lock_status`, `locked_spec_hash`, `spec_hash`, `impl_hash`, `proof_certificate_id`, and `toolchain`.
- **Supported Key Algorithms**:
  - `ed25519` (default; native zero-dependency verification in JDK 17–25 stdlib and `cosign`).
  - `ecdsa-p256` (NIST P-256 / SHA-256; native zero-dependency verification in **both** .NET 8+ BCL `ECDsa.ImportFromPem` and JDK 17+ stdlib and `cosign`).

---

## 6. Normative Consumer Verification Algorithm

Before loading classes/assemblies or importing built outputs, a conformant Consumer **MUST** execute in order:

1. **Verify cryptographic attestation**: Compute `DSSEv1` PAE bytes over the decoded in-toto Statement JSON and verify `dsseEnvelope.signatures[0].sig` against the pinned SPKI public key (rejecting unsigned bundles unless explicitly overridden by local dev policy).
2. **Verify artifact digests**: Confirm every `subject[]` entry in the in-toto Statement matches the exact SHA-256 bytes read from disk (`code.jar`/`code.dll`, `witness-manifest.json`, optional `triage.json`, or all `witness build` files), and confirm `manifest.code_jar.sha256` / `manifest.code_dll.sha256` matches.
3. **Validate manifest, policy, and triage consistency**: Validate against the runtime's v1 JSON Schema, require every export in `functions[]` to have `verdict == "VERIFIED"`, enforce locked-spec policy (`spec_lock_status == "locked"`, matching `locked_spec_hash`) when enabled, and when `triage.json` is bundled confirm `verifiable_core[]` structurally covers `exports` / initializers (reporting requirement text drift as warnings or hard errors under `--strict-triage`).
4. **Verify purity claims**: Confirm `attestations.no_io`, `no_clock`, `no_threads`, `no_random` are `true` and `violations` is empty (and optionally re-run the binary constant-pool / ECMA-335 scan).
5. **Isolate loading**: Load `code.jar` in a fresh `URLClassLoader` (parent `PlatformClassLoader`) or `code.dll` in an isolated `AssemblyLoadContext`.
6. **Enforce boundary contracts**: Check `contracts.pre_check_method` / parameter bounds on untrusted inputs and optionally validate `contracts.post_check_method`.

### Pure .NET 8+ Zero-NuGet Verification Snippet (`ecdsa-p256`)

```csharp
using System;
using System.IO;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

byte[] statementBytes = Convert.FromBase64String(dssePayloadB64);
byte[] pae = Encoding.UTF8.GetBytes(
    $"DSSEv1 {Encoding.UTF8.GetByteCount(payloadType)} {payloadType} {statementBytes.Length} "
).Concat(statementBytes).ToArray();

using var ecdsa = ECDsa.Create();
ecdsa.ImportFromPem(File.ReadAllText(pubPemPath));
if (!ecdsa.VerifyData(pae, Convert.FromBase64String(dsseSigB64),
    HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)) {
  throw new CryptographicException("Invalid Witness Sigstore DSSE signature");
}

var alc = new AssemblyLoadContext("witness-bundle", isCollectible: true);
using var stream = File.OpenRead(codeDllPath);
Assembly asm = alc.LoadFromStream(stream);
Type target = asm.GetType(invocationType, throwOnError: true)!;
// Invoke static method & pre*/post* checkers cleanly via reflection...
```

### Pure JDK 17–25 Zero-Dependency Verification Snippet (`ed25519` / `ecdsa-p256`)

```java
String sigAlg = pinnedPublicKey.getAlgorithm().equals("EC") ? "SHA256withECDSA" : "Ed25519";
Signature sig = Signature.getInstance(sigAlg);
sig.initVerify(pinnedPublicKey);
sig.update(pae);
if (!sig.verify(Base64.getDecoder().decode(dsseSigB64))) {
  throw new SecurityException("Invalid Witness Sigstore DSSE signature");
}

try (URLClassLoader loader = new URLClassLoader(
    new URL[]{codeJarPath.toUri().toURL()},
    ClassLoader.getPlatformClassLoader())) {
  Class<?> cls = Class.forName(invocationClass, true, loader);
}
```

---

## 7. Purity Profiles (JVMS §4.4 & ECMA-335 CLI Metadata)

- **JVM (`scan_jar_bytecode`)**: Two-tier JVMS constant-pool scan over every `.class` in `code.jar`:
  - All classes **MUST NOT** reference file/socket/HTTP/process I/O, `java.time` clocks, `System.currentTimeMillis`/`nanoTime`/`getenv`, `Thread`/`java.util.concurrent`, `Random`/`SecureRandom`/`UUID.randomUUID`, or `Unsafe`.
  - Proven classes (`witness/bundle/*`) **ADDITIONALLY MUST NOT** reference `java/io/*`, `java/lang/reflect/*`, `System.out`, `System.err`, or `System.exit`.
- **.NET (`scan_dotnet_assembly`)**: Pure-Python ECMA-335 PE/CLI `#~` `TypeRef` / `MemberRef` metadata scan over `code.dll` plus proven C# source scan (`Witness.Bundle.*`):
  - All types **MUST NOT** reference `System.IO.{File,FileStream,Directory,Path,StreamReader,StreamWriter}`, `System.Net.*`, `System.Diagnostics.Process*`, `System.DateTime*`, `System.TimeProvider`, `System.Diagnostics.Stopwatch`, `System.Threading.Timer`, `System.Timers.*`, `System.Environment.{GetEnvironmentVariable,GetEnvironmentVariables,TickCount,TickCount64}`, `System.Threading.{Thread,ThreadPool}`, `System.Threading.Tasks.{Task,Parallel}`, `System.Random`, `RandomNumberGenerator`, `System.Guid`, `DllImportAttribute`, `LibraryImportAttribute`, `Marshal`, `System.Reflection.Assembly`, `System.Reflection.Emit.*`, or `System.Activator`.
  - Proven `Witness.Bundle.*` sources **ADDITIONALLY MUST NOT** reference `System.Console`, `System.Environment`, `System.IO`, `System.Net`, `System.Reflection`, or `unsafe`.

---

## 8. Optional Triage Handoff (`triage.json`)

- Normative Schema: [`schemas/triage.v1.schema.json`](../schemas/triage.v1.schema.json) (`https://witness.obsvra.com/schemas/triage.v1.schema.json`).

Documents requirements outside the pure verifiable core alongside `boundary_contract` notes for integration tests, runtime monitors, observability checks, or simulation models.

### 8.1 Optional Human-Clarified Requirement Draft (`clarified-requirement.json`)

- Normative Schema: [`schemas/clarified-requirement.v1.schema.json`](../schemas/clarified-requirement.v1.schema.json) (`https://witness.obsvra.com/schemas/clarified-requirement.v1.schema.json`).

Teams may generate an editable prose summary from locked confirmation decisions via `witness clarify specs/<Name>.locked.json --out clarified-requirement.json --author <name>` and include it in a bundle via `--clarified-requirement clarified-requirement.json`. The artifact is hashed into the in-toto `subject[]` list of `bundle.sigstore.json`, **MUST** set `is_proven: false` (bundle verification fails closed otherwise), and is rendered side-by-side with the original requirement in `Witness Statement` with an explicit **HUMAN-EDITED DRAFT · NOT FORMALLY PROVEN** badge.

---

## 9. Versioning & Forward Compatibility

- Minor evolution within `format_version: "1"` is strictly **additive**. Conformant consumers **MUST** ignore unrecognized fields. Breaking structural changes **MUST** bump `format_version` to `"2"`.

---

## 10. Reference Producer & Conformance Verification Commands

```bash
# 1. Generate signing keys (Ed25519 for JVM/cosign, ECDSA P-256 for zero-dependency .NET + JVM + cosign)
witness keygen --algorithm ed25519 --out-private jvm.pem --out-public jvm.pub.pem
witness keygen --algorithm ecdsa-p256 --out-private dotnet.pem --out-public dotnet.pub.pem

# 2. Emit & verify a Verified JVM Bundle (add --mutation-check to sign spec tightness & testimony scores)
witness bundle src/split_payment.dfy src/apply_fee_cap.dfy src/post_transaction.dfy \
  --runtime jvm --out dist/bundles/payments-jvm --name payments-core \
  --signing-key jvm.pem --require-locked-specs [--triage triage.json] [--mutation-check]
witness bundle-verify dist/bundles/payments-jvm --public-key jvm.pub.pem

# 3. Emit & verify a Verified .NET Bundle
witness bundle src/split_payment.dfy src/apply_fee_cap.dfy src/post_transaction.dfy \
  --runtime dotnet --out dist/bundles/payments-dotnet --name payments-core \
  --signing-key dotnet.pem --require-locked-specs [--triage triage.json]
witness bundle-verify dist/bundles/payments-dotnet --public-key dotnet.pub.pem

# 4. Emit & verify a Build Provenance Attestation for any witness build target
witness build src/post_transaction.dfy --target py --out dist/verified --signing-key jvm.pem
witness attest-verify dist/verified/post_transaction.py.sigstore.json --public-key jvm.pub.pem

# 5. Generate a one-page print-ready Witness Statement audit memo (HTML or Markdown)
witness statement dist/bundles/payments-jvm --public-key jvm.pub.pem --out dist/bundles/payments-jvm/witness-statement.html
witness statement dist/verified/post_transaction.py.sigstore.json --public-key jvm.pub.pem --format md

# 6. Offline Sigstore `cosign` verification (CI-tested for all three above)
cosign verify-blob-attestation dist/bundles/payments-jvm/code.jar \
  --bundle dist/bundles/payments-jvm/bundle.sigstore.json \
  --key jvm.pub.pem --new-bundle-format --insecure-ignore-tlog \
  --type https://witness.obsvra.com/attestation/bundle/v1

cosign verify-blob-attestation dist/bundles/payments-dotnet/code.dll \
  --bundle dist/bundles/payments-dotnet/bundle.sigstore.json \
  --key dotnet.pub.pem --new-bundle-format --insecure-ignore-tlog \
  --type https://witness.obsvra.com/attestation/bundle/v1

cosign verify-blob-attestation dist/verified/post_transaction.py \
  --bundle dist/verified/post_transaction.py.sigstore.json \
  --key jvm.pub.pem --new-bundle-format --insecure-ignore-tlog \
  --type https://witness.obsvra.com/attestation/build/v1
```
