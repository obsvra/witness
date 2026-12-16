"""`witness verify <file.dfy>` and `witness draft <requirement>`.

`verify` wires cache.py (which wires verifier.py and fuzz.py together)
into a CLI. Exit codes (see HARNESS.md's CI gate wiring):
  0 - VERIFIED
  1 - REFUTED   (a real bug, with a concrete counterexample)
  2 - UNKNOWN   (couldn't confirm; likely a proof-tooling gap, not a bug)

Fully generic: which method to fuzz, its argument domains, and which
checker to call all come from the sidecar <name>.witness.json file next
to the given .dfy path. No function-specific code lives here.

`draft` runs stages [1]-[6] as one command: draft a spec, syntax-check
it, adversarially critique it, confirm the gate-passed findings with
the human interactively, lock the result, then construct and verify an
implementation. Deliberately one command rather than HARNESS.md's
originally-speced separate `witness draft`/`witness confirm` split --
there's no persisted "pending draft" artifact format for a separate
confirm step to resume from mid-way; locking only happens at the very
end, once everything's confirmed.
Exit codes:
  0 - implemented and verified -- written to src/<name>.dfy
  1 - drafted spec doesn't parse (syntax gate failed)
  2 - human rejected a finding; spec needs revision
  3 - stage [6] exhausted its attempt budget without verifying
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

from witness.build import SUPPORTED_TARGETS, build_verified, format_js_import_path
from witness.bundle import (
    SUPPORTED_BUNDLE_RUNTIMES,
    SUPPORTED_KEY_ALGORITHMS,
    build_dotnet_bundle,
    build_jvm_bundle,
    generate_signing_keypair,
    verify_build_attestation,
    verify_bundle,
)
from witness.cache import CacheEntry, get_or_verify
from witness.converge import DEFAULT_MAX_ROUNDS, converge_spec
from witness.envfile import load_env
from witness.fuzz import fuzz_against_spec, load_fuzz_spec, spec_path_for
from witness.implement import implement_and_verify
from witness.llm import CLI_PROVIDER_CHOICES
from witness.lock import load_locked_spec, lock_spec, write_locked_spec
from witness.manifest import discover_manifest, load_manifest
from witness.mutate import DEFAULT_MAX_MUTANTS, format_mutation_report_text, run_mutation_analysis
from witness.repo_verify import (
    render_json_summary,
    render_markdown_summary,
    render_text_summary,
    verify_repo,
)
from witness.statement import SUPPORTED_STATEMENT_FORMATS, generate_statement
from witness.syntax_gate import DEFAULT_MAX_DRAFT_ATTEMPTS
from witness.testgen import SUPPORTED_TESTGEN_MODES, generate_boundary_tests
from witness.timing import RunTimer
from witness.triage import format_triage_report, triage_requirement, triage_result_to_dict
from witness.ui import DEFAULT_HOST, DEFAULT_PORT, serve_ui

DEFAULT_SRC_DIR = Path(__file__).resolve().parent.parent / "src"


def _to_snake_case(name: str) -> str:
    s = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower()


def _render_refuted(target: str, entry: CacheEntry) -> str:
    call_args = ", ".join(str(a) for a in entry.witness_input)
    return f"Calling {target}({call_args}) returns {entry.witness_output}, violating '{entry.failed_check}'."


def _render_unknown(entry: CacheEntry) -> str:
    return (
        f"The prover couldn't confirm this yet -- ran {entry.trials_run} "
        "boundary and random test cases and found no violations, so this "
        "looks like a proof-tooling gap, not a bug."
    )


def verify_command(dfy_path: Path, spec_path: Path | None = None) -> int:
    try:
        entry, from_cache = get_or_verify(dfy_path, spec_path=spec_path)
    except Exception as exc:
        print(f"ERROR: Verification harness failed for {dfy_path}: {exc}", file=sys.stderr)
        return 3
    tag = " (cached)" if from_cache else ""

    if entry.verdict == "VERIFIED":
        print(f"VERIFIED{tag}: {dfy_path}")
        return 0

    if entry.verdict == "SPEC_DRIFT":
        print(f"SPEC_DRIFT{tag}: {dfy_path}")
        if entry.failed_check:
            print(entry.failed_check)
        return 4

    if entry.verdict == "ERROR":
        print(f"ERROR{tag}: {dfy_path}: {entry.failed_check or 'internal harness error'}", file=sys.stderr)
        return 3

    if entry.verdict == "REFUTED":
        if spec_path is not None:
            target_name = load_locked_spec(spec_path).method_name
        else:
            sidecar = spec_path_for(dfy_path)
            if sidecar.exists():
                target_name = load_fuzz_spec(sidecar).target
            else:
                target_name = Path(dfy_path).stem
        print(f"REFUTED{tag}: {dfy_path}")
        print(_render_refuted(target_name, entry))
        return 1

    print(f"UNKNOWN{tag}: {dfy_path}")
    print(_render_unknown(entry))
    return 2


def verify_all_command(
    manifest_path: Path | None = None,
    *,
    output_format: str = "text",
) -> int:
    manifest = load_manifest(manifest_path) if manifest_path is not None else discover_manifest(Path.cwd())
    if not manifest.functions:
        print("No verified functions found in manifest or src/*.dfy.")
        return 0
    report = verify_repo(manifest)
    if output_format == "markdown":
        print(render_markdown_summary(report))
    elif output_format == "json":
        print(render_json_summary(report))
    else:
        print(render_text_summary(report))
    return report.exit_code


def testgen_command(
    dfy_path: Path,
    *,
    mode: str = "Block",
    method_name: str | None = None,
    out_path: Path | None = None,
) -> int:
    target_out = out_path or dfy_path.with_name(f"{dfy_path.stem}_tests.dfy")
    res = generate_boundary_tests(dfy_path, method_name=method_name, mode=mode, out_path=target_out)
    if not res.success:
        print(f"TESTGEN FAILED ({mode}): {res.error}")
        return 1
    print(f"Generated {res.test_count} boundary test(s) for {res.method_name} -> {res.out_path}")
    return 0


def build_command(
    dfy_path: Path,
    *,
    target: str = "py",
    out_dir: Path | None = None,
    method_name: str | None = None,
    signing_key: Path | None = None,
    spec_path: Path | None = None,
) -> int:
    res = build_verified(
        dfy_path,
        target=target,
        out_dir=out_dir,
        method_name=method_name,
        signing_key=signing_key,
        spec_path=spec_path,
    )
    if not res.success:
        print(f"BUILD FAILED ({target}): {res.error}")
        return 1
    if res.wrapper_path is not None:
        print(f"VERIFIED & EXPORTED ({target}): {res.wrapper_path}")
        if res.types_path is not None:
            if res.types_path.suffix == ".h":
                label = "C-ABI Header (.h)"
            elif res.types_path.name == "pom.xml":
                label = "Maven POM (pom.xml)"
            else:
                label = "Types (.d.ts)"
            print(f"  {label}: {res.types_path}")
        if target in ("js", "ts"):
            camel = res.method_name[:1].lower() + res.method_name[1:]
            print(f'  Import as: import {{ {camel} }} from "{format_js_import_path(res.wrapper_path)}";')
        elif target == "py":
            print(f"  Import as: from {res.out_dir.name}.{res.wrapper_path.stem} import {res.wrapper_path.stem}")
        elif target == "rs":
            print(f"  Cargo crate: {res.artifact_dir}")
        elif target == "go":
            print(f"  Go module: {res.artifact_dir}")
        elif target == "cs":
            print(f"  .NET library: {res.artifact_dir}")
        elif target == "java":
            print(f"  Java project: {res.artifact_dir}")
    else:
        print(f"VERIFIED & EXPORTED ({target}): {res.artifact_dir}")
    if res.attestation_path is not None:
        print(f"  Sigstore attestation: {res.attestation_path}")
    return 0


def attest_verify_command(attestation_path: Path, *, public_key: Path) -> int:
    res = verify_build_attestation(attestation_path, public_key=public_key)
    if not res.valid:
        for err in res.errors:
            print(f"INVALID: {err}")
        return 1
    pred = res.manifest or {}
    print(f"ATTESTATION VALID: {attestation_path}")
    print(f"  Method / Target: {pred.get('method_name')} ({pred.get('target')})")
    print(f"  Lock status:     {pred.get('spec_lock_status')}")
    print(f"  proof_cert_id:   {pred.get('proof_certificate_id')}")
    return 0


def triage_command(requirement: str, provider: str | None = None, out_path: Path | None = None) -> int:
    print("Stage [0]: separating verifiable core logic from effectful shell...")
    triage = triage_requirement(requirement, provider=provider)
    print()
    print(format_triage_report(triage))
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(triage_result_to_dict(triage), indent=2) + "\n")
        print(f"\nWrote triage report: {out_path}")
    return 0 if triage.formalizable else 1


def keygen_command(private_out: Path, public_out: Path, *, algorithm: str = "ed25519") -> int:
    generate_signing_keypair(private_out, public_out, algorithm=algorithm)
    print(f"Generated {algorithm} signing keypair:")
    print(f"  Private key (keep secret): {private_out}")
    print(f"  Public key  (share/pin):   {public_out}")
    return 0


def bundle_command(
    dfy_paths: list[Path],
    *,
    runtime: str = "jvm",
    manifest_path: Path | None = None,
    out_dir: Path,
    bundle_name: str = "witness-bundle",
    bundle_version: str = "0.1.0",
    signing_key: Path | None = None,
    allow_unsigned: bool = False,
    triage_path: Path | None = None,
    require_locked_specs: bool = False,
    mutation_check: bool = False,
) -> int:
    inputs = list(dfy_paths)
    if manifest_path is not None or not inputs:
        target_manifest = manifest_path or discover_manifest(Path.cwd())
        if target_manifest is None:
            print("BUNDLE FAILED: pass one or more .dfy files or run in a directory with witness.toml.")
            return 2
        repo_manifest = load_manifest(target_manifest)
        for fn in repo_manifest.functions:
            if fn.impl_path not in inputs:
                inputs.append(fn.impl_path)

    builder = build_dotnet_bundle if runtime == "dotnet" else build_jvm_bundle
    res = builder(
        inputs,
        out_dir=out_dir,
        bundle_name=bundle_name,
        bundle_version=bundle_version,
        signing_key=signing_key,
        allow_unsigned=allow_unsigned,
        triage_path=triage_path,
        require_locked_specs=require_locked_specs,
        mutation_check=mutation_check,
    )
    if not res.success:
        print(f"BUNDLE FAILED: {res.error}")
        return 1

    print(f"VERIFIED & BUNDLED [{runtime}] ({len(res.functions)} function(s)): {res.bundle_dir}")
    if runtime == "dotnet":
        print(f"  code.dll:              {res.code_artifact_path} (sha256:{res.code_artifact_sha256})")
    else:
        print(f"  code.jar:              {res.code_jar_path} (sha256:{res.code_jar_sha256})")
    print(f"  witness-manifest.json: {res.manifest_path} (sha256:{res.manifest_sha256})")
    if res.sig_path is not None:
        print(f"  bundle.sigstore.json:  {res.sig_path}")
    if res.triage_path is not None:
        print(f"  triage.json:           {res.triage_path}")
    print(f"  proof_certificate_id:  {res.proof_certificate_id}")
    return 0


def bundle_verify_command(
    bundle_dir: Path,
    *,
    public_key: Path | None = None,
    allow_unsigned: bool = False,
) -> int:
    res = verify_bundle(bundle_dir, public_key=public_key, allow_unsigned=allow_unsigned)
    for w in res.warnings:
        print(f"WARNING: {w}")
    if not res.valid:
        for err in res.errors:
            print(f"INVALID: {err}")
        return 1
    assert res.manifest is not None
    fns = [f["name"] for f in res.manifest.get("functions", [])]
    is_dotnet = res.manifest.get("runtime") == "dotnet" or "code_dll" in res.manifest
    code_label = "code.dll sha256" if is_dotnet else "code.jar sha256"
    code_sha = res.manifest.get("code_dll", {}).get("sha256") if is_dotnet else res.manifest.get("code_jar", {}).get("sha256")
    print(f"BUNDLE VALID: {bundle_dir} ({res.manifest.get('bundle_name')} v{res.manifest.get('bundle_version')})")
    print(f"  Functions ({len(fns)}): {', '.join(fns)}")
    print(f"  {code_label:16s} {code_sha}")
    print(f"  proof_cert_id:    {res.manifest.get('proof_certificate_id')}")
    return 0


def statement_command(
    target: Path,
    *,
    public_key: Path | None = None,
    output_format: str = "html",
    out_path: Path | None = None,
    allow_unsigned: bool = False,
) -> int:
    target_p = Path(target)
    resolved_out = out_path
    if resolved_out is None and output_format.strip().lower() == "html":
        if target_p.is_dir():
            resolved_out = target_p / "witness-statement.html"
        else:
            resolved_out = Path(f"{target_p}.statement.html")

    res = generate_statement(
        target_p,
        public_key=public_key,
        output_format=output_format,
        out_path=resolved_out,
        allow_unsigned=allow_unsigned,
    )
    if not res.success:
        for err in res.errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    for warn in res.warnings:
        print(f"WARNING: {warn}", file=sys.stderr)
    if res.out_path is not None:
        print(f"WROTE STATEMENT [{res.verification_status}]: {res.out_path}")
    else:
        print(res.content, end="")
    return 0


def mutate_command(
    dfy_path: Path,
    *,
    spec_path: Path | None = None,
    mode: str = "both",
    output_format: str = "text",
    max_mutants: int = DEFAULT_MAX_MUTANTS,
    method_name: str | None = None,
) -> int:
    report = run_mutation_analysis(
        dfy_path,
        spec_path=spec_path,
        mode=mode,
        max_mutants=max_mutants,
        method_name=method_name,
    )
    if output_format == "json":
        print(json.dumps(report.to_dict(include_all_mutants=True), indent=2))
    else:
        print(format_mutation_report_text(report), end="")
    return 0


def draft_command(
    requirement: str,
    provider: str | None = None,
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    critique_mode: str = "concrete",
    two_step: bool = False,
    export_tests: bool = False,
    build_target: str | None = None,
    build_out: Path | None = None,
    verbose: bool = False,
) -> int:
    timer = RunTimer()
    try:
        return _draft_command(
            requirement,
            timer,
            provider=provider,
            max_rounds=max_rounds,
            critique_mode=critique_mode,
            two_step=two_step,
            export_tests=export_tests,
            build_target=build_target,
            build_out=build_out,
            verbose=verbose,
        )
    finally:
        timer.write()


def _draft_command(
    requirement: str,
    timer: RunTimer,
    provider: str | None = None,
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    critique_mode: str = "concrete",
    two_step: bool = False,
    export_tests: bool = False,
    build_target: str | None = None,
    build_out: Path | None = None,
    verbose: bool = False,
) -> int:
    def _on_round_start(round_num: int, total: int) -> None:
        if round_num == 1:
            print(f"[Round 1/{total}] Drafting contract and running soundness checks...")
        else:
            print(f"\n[Round {round_num}/{total}] Revising contract against your feedback...")

    def _on_spec_ready(round_num: int, spec, syntax_result) -> None:
        param_summary = ", ".join(p["name"] for p in spec.parameters)
        print(
            f"Contract ready: {spec.method_name}({param_summary}) "
            f"[{len(spec.requires)} precondition(s), {len(spec.ensures)} guarantee(s)]"
        )
        if verbose:
            print()
            print(spec.to_dafny())
            if syntax_result.non_vacuity and syntax_result.non_vacuity.status == "unknown":
                print(f"\nNote: {syntax_result.non_vacuity.detail}")
        print("\nChecking for edge cases and ambiguities...")

    conv = converge_spec(
        requirement,
        max_rounds=max_rounds,
        max_draft_attempts=DEFAULT_MAX_DRAFT_ATTEMPTS,
        critique_mode=critique_mode,
        two_step=two_step,
        provider=provider,
        timer=timer,
        on_round_start=_on_round_start,
        on_spec_ready=_on_spec_ready,
    )

    if not conv.converged:
        if conv.status == "syntax_failed":
            print(f"Could not produce a valid contract after {DEFAULT_MAX_DRAFT_ATTEMPTS} attempt(s):")
            for err in conv.last_errors:
                print(err)
            return 1
        if conv.status == "constraint_failed":
            print(f"\nCould not satisfy all confirmed examples after {DEFAULT_MAX_DRAFT_ATTEMPTS} attempt(s):")
            for err in conv.last_errors:
                print(err)
            return 2
        print(f"\nDid not converge within {max_rounds} round(s) -- stopping before lock.")
        return 2

    assert conv.spec is not None and conv.confirmation is not None
    spec = conv.spec
    print(f"\nConfirmed in {len(conv.rounds)} round(s) ({len(conv.accepted_decisions)} example(s) accepted).")

    print("Locking confirmed contract...")
    with timer.stage("stage4_lock"):
        locked = lock_spec(spec, requirement, conv.confirmation)

    print("Constructing and proving implementation...")
    with timer.stage("stage6_implement_and_verify"):
        impl_result = implement_and_verify(spec, provider=provider)

    if not impl_result.success:
        print(f"\nCould not prove implementation after {impl_result.attempts} attempt(s). Checking for counterexamples...")
        try:
            with tempfile.TemporaryDirectory(prefix="witness_stage6_fallback_") as tmp:
                cand_path = Path(tmp) / (_to_snake_case(spec.method_name) + ".dfy")
                cand_path.write_text(impl_result.dfy_text)
                fuzz_res = fuzz_against_spec(cand_path, spec)
            if fuzz_res.verdict == "REFUTED":
                entry = CacheEntry(
                    verdict="REFUTED",
                    witness_input=list(fuzz_res.witness_input),
                    witness_output=fuzz_res.witness_output,
                    failed_check=fuzz_res.failed_check,
                )
                print(f"REFUTED: {_render_refuted(spec.method_name, entry)}")
                return 1
            entry = CacheEntry(verdict="UNKNOWN", trials_run=fuzz_res.trials_run)
            print(f"UNKNOWN: {_render_unknown(entry)}")
            return 2
        except Exception as exc:
            print(f"Could not disambiguate failed candidate ({exc}).")
            if verbose and impl_result.last_error:
                print(impl_result.last_error)
            return 3

    lock_path = write_locked_spec(locked)
    filename = _to_snake_case(spec.method_name) + ".dfy"
    out_path = DEFAULT_SRC_DIR / filename

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(impl_result.dfy_text)

    exported_test_path: Path | None = None
    if export_tests:
        test_out = out_path.with_name(f"{out_path.stem}_tests.dfy")
        tg = generate_boundary_tests(out_path, method_name=spec.method_name, out_path=test_out)
        if tg.success:
            exported_test_path = tg.out_path
        else:
            print(f"Warning: boundary test export failed: {tg.error}")

    build_res = None
    if build_target:
        build_res = build_verified(out_path, target=build_target, out_dir=build_out, method_name=spec.method_name)
        if not build_res.success:
            print(f"Warning: verified {build_target} build failed: {build_res.error}")

    print("\n=== Witness Summary ===")
    print(f"  Verified in:    {impl_result.attempts} attempt(s)")
    print(f"  Locked spec:    {lock_path} ({locked.content_hash[:16]}...)")
    print(f"  Verified proof: {out_path}")
    if exported_test_path is not None:
        print(f"  Boundary tests: {exported_test_path}")
    if build_res is not None and build_res.success:
        exported = build_res.wrapper_path or build_res.artifact_dir
        print(f"  Exported ({build_target}):  {exported}")
        if build_res.types_path is not None:
            print(f"  Types (.d.ts):  {build_res.types_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    load_env()
    parser = argparse.ArgumentParser(prog="witness")
    subparsers = parser.add_subparsers(dest="command", required=True)

    verify_parser = subparsers.add_parser(
        "verify", help="Verify a .dfy file (or --all repo functions incrementally), disambiguating REFUTED/UNKNOWN"
    )
    verify_parser.add_argument("dfy_path", type=Path, nargs="?", default=None)
    verify_parser.add_argument(
        "--spec",
        dest="spec_path",
        type=Path,
        default=None,
        help="Optional locked spec JSON (specs/<Name>.locked.json) for 3-part cache key & auto-generated fuzz checker",
    )
    verify_parser.add_argument(
        "--all",
        dest="verify_all",
        action="store_true",
        help="Incrementally verify every function in witness.toml (or auto-discovered src/*.dfy) with depgraph invalidation",
    )
    verify_parser.add_argument(
        "--manifest",
        dest="manifest_path",
        type=Path,
        default=None,
        help="Path to witness.toml manifest (implies --all)",
    )
    verify_parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Output format for --all (default: text; use markdown for PR comments)",
    )

    draft_parser = subparsers.add_parser(
        "draft", help="Draft a spec from a requirement, critique it, and confirm it interactively (stages 1-6)"
    )
    draft_parser.add_argument("requirement", type=str)
    draft_parser.add_argument(
        "--provider",
        choices=CLI_PROVIDER_CHOICES,
        default=None,
        help="Override the LLM provider for all stages (default: inferred from stage model/env)",
    )
    draft_parser.add_argument(
        "--max-rounds",
        type=int,
        default=DEFAULT_MAX_ROUNDS,
        help=f"Maximum confirmation/redraft convergence rounds (default: {DEFAULT_MAX_ROUNDS})",
    )
    draft_parser.add_argument(
        "--critique-mode",
        choices=("concrete", "symbolic", "hybrid"),
        default="concrete",
        help="Stage [2] adversarial critique strategy (default: concrete)",
    )
    draft_parser.add_argument(
        "--two-step",
        action="store_true",
        help="Use Stage [1] two-step synthesis (extract & lock ontology + elicit ambiguities before contracts)",
    )
    draft_parser.add_argument(
        "--export-tests",
        action="store_true",
        help="Also export a boundary test suite via `dafny generate-tests` once verified",
    )
    draft_parser.add_argument(
        "--build-target",
        choices=SUPPORTED_TARGETS,
        default=None,
        help="Compile the verified proof into an importable host-language artifact (py, js, ts, go, cs, rs, java)",
    )
    draft_parser.add_argument(
        "--build-out",
        type=Path,
        default=None,
        help="Output directory for --build-target (default: dist/verified)",
    )
    draft_parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show raw Dafny specification text and prover diagnostics during interactive confirmation",
    )

    triage_parser = subparsers.add_parser(
        "triage", help="Stage [0]: isolate verifiable core components from effectful shell boundaries"
    )
    triage_parser.add_argument("requirement", type=str)
    triage_parser.add_argument(
        "--provider",
        choices=CLI_PROVIDER_CHOICES,
        default=None,
        help="Override the LLM provider (default: inferred from stage 1 model/env)",
    )
    triage_parser.add_argument(
        "--out",
        dest="out_path",
        type=Path,
        default=None,
        help="Optional output path for JSON triage report (e.g., triage.json)",
    )

    testgen_parser = subparsers.add_parser(
        "testgen", help="Export a standalone Dafny boundary test suite via `dafny generate-tests`"
    )
    testgen_parser.add_argument("dfy_path", type=Path)
    testgen_parser.add_argument("--mode", choices=SUPPORTED_TESTGEN_MODES, default="Block")
    testgen_parser.add_argument("--method", dest="method_name", default=None)
    testgen_parser.add_argument("--out", dest="out_path", type=Path, default=None)

    build_parser = subparsers.add_parser(
        "build", help="Verify and compile a .dfy file into a ready-to-import host-language artifact"
    )
    build_parser.add_argument("dfy_path", type=Path)
    build_parser.add_argument("--target", choices=SUPPORTED_TARGETS, default="py")
    build_parser.add_argument("--out", dest="out_dir", type=Path, default=None)
    build_parser.add_argument("--method", dest="method_name", default=None)
    build_parser.add_argument(
        "--spec",
        dest="spec_path",
        type=Path,
        default=None,
        help="Verify contract binding against this locked spec JSON before building",
    )
    build_parser.add_argument(
        "--signing-key",
        dest="signing_key",
        type=Path,
        default=None,
        help="Emit a Sigstore v0.3 build provenance attestation signed with this PEM key",
    )

    attest_verify_parser = subparsers.add_parser(
        "attest-verify", help="Verify a Sigstore v0.3 build provenance attestation against its built artifacts"
    )
    attest_verify_parser.add_argument("attestation_path", type=Path)
    attest_verify_parser.add_argument("--public-key", dest="public_key", type=Path, required=True, help="Pinned PEM public key")

    keygen_parser = subparsers.add_parser(
        "keygen", help="Generate a signing keypair for Witness bundles and build attestations"
    )
    keygen_parser.add_argument("--algorithm", choices=SUPPORTED_KEY_ALGORITHMS, default="ed25519")
    keygen_parser.add_argument("--out-private", dest="private_out", type=Path, default=Path("witness-signing-key.pem"))
    keygen_parser.add_argument("--out-public", dest="public_out", type=Path, default=Path("witness-signing-pub.pem"))

    bundle_parser = subparsers.add_parser(
        "bundle",
        help="Package unmodified Dafny-compiled JVM or .NET bytecode, manifest, attestations, and Sigstore v0.3 signature",
    )
    bundle_parser.add_argument("dfy_paths", nargs="*", type=Path)
    bundle_parser.add_argument("--runtime", choices=SUPPORTED_BUNDLE_RUNTIMES, default="jvm", help="Target managed runtime (jvm or dotnet)")
    bundle_parser.add_argument("--manifest", dest="manifest_path", type=Path, default=None, help="Read .dfy targets from witness.toml")
    bundle_parser.add_argument("--out", dest="out_dir", type=Path, required=True, help="Output bundle directory")
    bundle_parser.add_argument("--name", dest="bundle_name", default="witness-bundle")
    bundle_parser.add_argument("--version", dest="bundle_version", default="0.1.0")
    bundle_parser.add_argument("--signing-key", dest="signing_key", type=Path, default=None, help="PKCS#8 private key PEM (Ed25519 or ECDSA P-256)")
    bundle_parser.add_argument("--allow-unsigned", action="store_true", help="Emit bundle without bundle.sigstore.json (local dev only)")
    bundle_parser.add_argument("--triage", dest="triage_path", type=Path, default=None, help="Optional Stage 0 triage.json to include")
    bundle_parser.add_argument("--require-locked-specs", action="store_true", help="Fail if any input lacks specs/<Method>.locked.json")
    bundle_parser.add_argument(
        "--mutation-check",
        action="store_true",
        help="Run W-2 impl/spec mutation checks and embed signed spec_strength scores in witness-manifest.json",
    )

    mutate_parser = subparsers.add_parser(
        "mutate",
        help="W-2: Measure spec tightness (impl mutants) and testimony coverage (spec boundary mutants)",
    )
    mutate_parser.add_argument("dfy_path", type=Path)
    mutate_parser.add_argument("--spec", dest="spec_path", type=Path, default=None, help="Locked spec JSON with confirmations[]")
    mutate_parser.add_argument("--mode", choices=("impl", "spec", "both"), default="both")
    mutate_parser.add_argument("--format", dest="output_format", choices=("text", "json"), default="text")
    mutate_parser.add_argument("--max-mutants", type=int, default=DEFAULT_MAX_MUTANTS)
    mutate_parser.add_argument("--method", dest="method_name", default=None)

    bundle_verify_parser = subparsers.add_parser(
        "bundle-verify", help="Verify a Witness JVM or .NET bundle's hashes, purity scan, and Sigstore signature"
    )
    bundle_verify_parser.add_argument("bundle_dir", type=Path)
    bundle_verify_parser.add_argument("--public-key", dest="public_key", type=Path, default=None, help="Pinned Ed25519 public key PEM")
    bundle_verify_parser.add_argument("--allow-unsigned", action="store_true")

    statement_parser = subparsers.add_parser(
        "statement",
        help="Generate a one-page Paper audit memo (HTML or Markdown) from a verified bundle or build attestation",
    )
    statement_parser.add_argument("target", type=Path, help="Bundle directory or *.sigstore.json build attestation")
    statement_parser.add_argument("--public-key", dest="public_key", type=Path, default=None, help="Pinned public key PEM")
    statement_parser.add_argument("--format", dest="output_format", choices=SUPPORTED_STATEMENT_FORMATS, default="html")
    statement_parser.add_argument("--out", dest="out_path", type=Path, default=None, help="Output file path")
    statement_parser.add_argument("--allow-unsigned", action="store_true", help="Allow generating statement for unsigned local dev bundles")

    ui_parser = subparsers.add_parser(
        "ui", help="Launch the lightweight local web UI for adversarial interviews & repo verification"
    )
    ui_parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind host (default: {DEFAULT_HOST})")
    ui_parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT})")
    ui_parser.add_argument("--no-open", action="store_true", help="Do not automatically open the browser")
    ui_parser.add_argument("--manifest", dest="manifest_path", type=Path, default=None, help="Optional witness.toml path")

    args = parser.parse_args(argv)

    if args.command == "verify":
        if args.verify_all or args.manifest_path is not None:
            return verify_all_command(manifest_path=args.manifest_path, output_format=args.output_format)
        if args.dfy_path is None:
            verify_parser.print_help()
            return 2
        return verify_command(args.dfy_path, spec_path=args.spec_path)
    if args.command == "triage":
        return triage_command(args.requirement, provider=args.provider, out_path=args.out_path)
    if args.command == "keygen":
        return keygen_command(args.private_out, args.public_out, algorithm=args.algorithm)
    if args.command == "bundle":
        return bundle_command(
            args.dfy_paths,
            runtime=args.runtime,
            manifest_path=args.manifest_path,
            out_dir=args.out_dir,
            bundle_name=args.bundle_name,
            bundle_version=args.bundle_version,
            signing_key=args.signing_key,
            allow_unsigned=args.allow_unsigned,
            triage_path=args.triage_path,
            require_locked_specs=args.require_locked_specs,
            mutation_check=args.mutation_check,
        )
    if args.command == "mutate":
        return mutate_command(
            args.dfy_path,
            spec_path=args.spec_path,
            mode=args.mode,
            output_format=args.output_format,
            max_mutants=args.max_mutants,
            method_name=args.method_name,
        )
    if args.command == "bundle-verify":
        return bundle_verify_command(
            args.bundle_dir,
            public_key=args.public_key,
            allow_unsigned=args.allow_unsigned,
        )
    if args.command == "statement":
        return statement_command(
            args.target,
            public_key=args.public_key,
            output_format=args.output_format,
            out_path=args.out_path,
            allow_unsigned=args.allow_unsigned,
        )
    if args.command == "attest-verify":
        return attest_verify_command(args.attestation_path, public_key=args.public_key)
    if args.command == "testgen":
        return testgen_command(args.dfy_path, mode=args.mode, method_name=args.method_name, out_path=args.out_path)
    if args.command == "build":
        return build_command(
            args.dfy_path,
            target=args.target,
            out_dir=args.out_dir,
            method_name=args.method_name,
            signing_key=args.signing_key,
            spec_path=args.spec_path,
        )
    if args.command == "ui":
        return serve_ui(
            Path.cwd(),
            host=args.host,
            port=args.port,
            open_browser=not args.no_open,
            manifest_path=args.manifest_path,
        )
    if args.command == "draft":
        return draft_command(
            args.requirement,
            provider=args.provider,
            max_rounds=args.max_rounds,
            critique_mode=args.critique_mode,
            two_step=args.two_step,
            export_tests=args.export_tests,
            build_target=args.build_target,
            build_out=args.build_out,
            verbose=args.verbose,
        )

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
