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
import os
import re
import sys
import tempfile
from pathlib import Path

from witness.batch import (
    add_items_to_batch,
    create_batch,
    load_batch_toml,
    load_triage_items,
    pick_next_work_items,
    run_batch_worker,
    summarize_batch,
)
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
from witness.lock import draft_spec_from_locked, load_locked_spec, lock_spec, write_locked_spec
from witness.manifest import discover_manifest, load_manifest
from witness.mutate import DEFAULT_MAX_MUTANTS, format_mutation_report_text, run_mutation_analysis
from witness.oracle import generate_oracle_tests
from witness.spec_diff import (
    diff_locked_specs,
    diff_spec_against_git_ref,
    format_spec_diff_markdown,
    format_spec_diff_text,
)
from witness.provider_batch import (
    SUPPORTED_BATCH_PROVIDERS,
    SUPPORTED_WAVE_STAGES,
    cancel_batch_wave,
    collect_all_active_waves,
    collect_batch_wave,
    submit_batch_wave,
)
from witness.repo_verify import (
    render_json_summary,
    render_markdown_summary,
    render_text_summary,
    verify_repo,
)
from witness.review import (
    create_review_token,
    export_review_html,
    export_review_packet,
    format_review_url,
    import_review_packet,
    list_review_tokens,
    revoke_review_token,
)
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.session import (
    HUMAN_GATE_STATUSES,
    STATUS_AWAITING_AMBIGUITIES,
    STATUS_AWAITING_CONFIRMATION,
    STATUS_AWAITING_RATIFICATION,
    STATUS_CONFLICT_RESOLUTION,
    SessionRecord,
    SessionStore,
    can_resolve_conflict,
    create_session,
    default_respondent,
    is_finding_assigned_to,
    ratify_session,
    record_ambiguities,
    record_decisions,
    resolve_conflicts,
    resolve_respondent_profile,
    retry_session,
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
    spec_path: Path | None = None,
) -> int:
    target_out = out_path or dfy_path.with_name(f"{dfy_path.stem}_tests.dfy")
    res = generate_boundary_tests(
        dfy_path,
        method_name=method_name,
        mode=mode,
        out_path=target_out,
        spec_path=spec_path,
    )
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
    clarified_requirement_path: Path | None = None,
    require_locked_specs: bool = False,
    mutation_check: bool = False,
    allow_triage_drift: bool = False,
    strict_triage: bool = False,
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
        clarified_requirement_path=clarified_requirement_path,
        require_locked_specs=require_locked_specs,
        mutation_check=mutation_check,
        allow_triage_drift=allow_triage_drift,
        strict_triage=strict_triage,
    )
    for w in getattr(res, "warnings", []) or []:
        print(f"WARNING: {w}")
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
    if res.clarified_requirement_path is not None:
        print(f"  clarified-req (draft): {res.clarified_requirement_path}")
    print(f"  proof_certificate_id:  {res.proof_certificate_id}")
    return 0


def clarify_command(
    locked_paths: list[Path],
    *,
    out_path: Path | None = None,
    author: str | None = None,
    edited_text: str | None = None,
) -> int:
    from witness.clarify import draft_clarified_requirement_from_locks

    resolved_author = (author or os.environ.get("WITNESS_ACTOR") or os.environ.get("USER") or "unknown").strip()
    try:
        artifact = draft_clarified_requirement_from_locks(
            locked_paths,
            author=resolved_author,
            edited_text=edited_text,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"CLARIFY FAILED: {exc}", file=sys.stderr)
        return 1
    rendered = json.dumps(artifact, indent=2) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote human-clarified requirement draft (is_proven=false) -> {out_path}")
    else:
        print(rendered, end="")
    return 0


def bundle_verify_command(
    bundle_dir: Path,
    *,
    public_key: Path | None = None,
    allow_unsigned: bool = False,
    allow_triage_drift: bool = False,
    strict_triage: bool = False,
) -> int:
    res = verify_bundle(
        bundle_dir,
        public_key=public_key,
        allow_unsigned=allow_unsigned,
        allow_triage_drift=allow_triage_drift,
        strict_triage=strict_triage,
    )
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


def diff_command(
    spec_a: Path,
    spec_b: Path | None = None,
    *,
    git_ref: str | None = None,
    output_format: str = "text",
) -> int:
    try:
        if git_ref:
            report = diff_spec_against_git_ref(spec_a, git_ref=git_ref)
        else:
            if spec_b is None:
                print("ERROR: provide either a second spec path or --git-ref <ref>", file=sys.stderr)
                return 1
            report = diff_locked_specs(spec_a, spec_b)
    except Exception as exc:
        print(f"SPEC DIFF ERROR: {exc}", file=sys.stderr)
        return 1

    if output_format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    elif output_format == "markdown":
        print(format_spec_diff_markdown(report))
    else:
        print(format_spec_diff_text(report))
    return 0


def oracle_command(
    dfy_path: Path,
    *,
    sut: str,
    target: str = "py",
    mode: str = "exact",
    spec_path: Path | None = None,
    out_dir: Path | None = None,
    cases_jsonl: Path | None = None,
    trials: int = 100,
    seed: int = 42,
    run: bool = False,
) -> int:
    res = generate_oracle_tests(
        dfy_path,
        target=target,
        sut=sut,
        mode=mode,
        spec_path=spec_path,
        out_dir=out_dir,
        cases_jsonl=cases_jsonl,
        trials=trials,
        seed=seed,
        run=run,
    )
    if not res.success:
        print(f"ORACLE FAILED ({target}/{mode}): {res.error}", file=sys.stderr)
        return 1
    print(f"VERIFIED ORACLE TEST SUITE ({target}/{mode}): {res.test_file_path}")
    print(f"  Oracle module:  {res.oracle_module_path}")
    if res.checker_module_path is not None:
        print(f"  Contract check: {res.checker_module_path}")
    print(f"  Cases queued:   {res.cases_count}")
    if run:
        if res.run_passed:
            print("ORACLE RUN: PASS")
            return 0
        print("ORACLE RUN: FAIL")
        if res.run_output:
            print(res.run_output)
        return 1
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
    async_queue: bool = False,
    batch_name: str | None = None,
    lock_only: bool = False,
    pin_examples: bool = False,
    repo_root: Path | None = None,
) -> int:
    if async_queue:
        root = Path(repo_root or Path.cwd()).resolve()
        store = SessionStore(root)
        targets = [build_target] if build_target else ["py"]
        item = {
            "requirement": requirement,
            "critique_mode": critique_mode,
            "max_rounds": max_rounds,
            "two_step": two_step,
            "export_tests": export_tests,
            "build_targets": targets,
            "auto_prove": not lock_only,
            "provider": provider,
        }
        if batch_name:
            existing = store.load_batch(batch_name)
            if existing is not None:
                batch, added = add_items_to_batch(store, existing.id, [item])
                sess = added[0]
            else:
                batch, added = create_batch(store, batch_name, [item], source="cli")
                sess = added[0]
            print(f"Queued session {sess.id} in batch {batch.name} ({batch.id}).")
            print(f"  Next: witness batch run {batch.id}")
        else:
            sess = create_session(
                store,
                requirement,
                critique_mode=critique_mode,
                max_rounds=max_rounds,
                two_step=two_step,
                export_tests=export_tests,
                build_targets=targets,
                auto_prove=not lock_only,
                provider=provider,
            )
            print(f"Queued async session: {sess.id}")
            print("  Next: witness batch run")
        print("  Review ready cases with: witness inbox  (or `witness ui`)")
        return 0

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
            lock_only=lock_only,
            pin_examples=pin_examples,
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
    lock_only: bool = False,
    pin_examples: bool = False,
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
        locked = lock_spec(spec, requirement, conv.confirmation, pin_accepted=pin_examples)
        spec = draft_spec_from_locked(locked) or spec
        if lock_only:
            lock_path = write_locked_spec(locked)

    if lock_only:
        print("\n=== Witness Summary (Lock Only) ===")
        print(f"  Locked spec:    {lock_path} ({locked.content_hash[:16]}...)")
        return 0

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


def _default_batch_concurrency() -> int:
    if os.environ.get("WITNESS_LOCAL_BASE_URL", "").strip():
        return 1
    return 3


def batch_create_command(
    requirements: list[str],
    *,
    name: str | None = None,
    from_toml: Path | None = None,
    from_triage: Path | None = None,
    critique_mode: str | None = None,
    max_rounds: int | None = None,
    two_step: bool = False,
    export_tests: bool = True,
    build_targets: list[str] | None = None,
    lock_only: bool = False,
    provider: str | None = None,
    quorum: int | None = None,
    respondents: list[str] | None = None,
    arbiter: str | None = None,
    routes: list[str] | None = None,
    repo_root: Path | None = None,
) -> int:
    store = SessionStore(Path(repo_root or Path.cwd()).resolve())
    defaults: dict[str, object] = {}
    triage_rel: str | None = None
    source = "cli"
    items: list[dict | str] = []
    batch_name = name

    if from_toml is not None:
        toml_name, toml_defaults, toml_items = load_batch_toml(from_toml)
        batch_name = batch_name or toml_name
        defaults.update(toml_defaults)
        items.extend(toml_items)
        source = "toml"
    elif from_triage is not None:
        triage_name, triage_items = load_triage_items(from_triage)
        batch_name = batch_name or triage_name
        items.extend(triage_items)
        triage_rel = str(from_triage)
        source = "triage"
    elif requirements:
        items.extend(requirements)
    else:
        print("Error: supply one or more requirements, --from-toml, or --from-triage.", file=sys.stderr)
        return 2

    if critique_mode is not None:
        defaults["critique_mode"] = critique_mode
    if max_rounds is not None:
        defaults["max_rounds"] = max_rounds
    if two_step:
        defaults["two_step"] = True
    if not export_tests:
        defaults["export_tests"] = False
    if build_targets:
        defaults["build_targets"] = list(build_targets)
    if lock_only:
        defaults["auto_prove"] = False
    if provider is not None:
        defaults["provider"] = provider
    if quorum is not None:
        defaults["quorum"] = int(quorum)
    if respondents:
        defaults["respondents"] = list(respondents)
    if arbiter is not None:
        defaults["arbiter"] = arbiter
    if routes:
        routing = dict(defaults.get("category_routing") or {}) if isinstance(defaults.get("category_routing"), dict) else {}
        for spec_str in routes:
            if "=" not in spec_str:
                print(f"Error: --route must be CATEGORY=TARGETS (got {spec_str!r})", file=sys.stderr)
                return 2
            cat_raw, targets_raw = spec_str.split("=", 1)
            cat_key = cat_raw.strip().upper()
            targets = [t.strip() for t in targets_raw.split(",") if t.strip()]
            if cat_key and targets:
                routing[cat_key] = targets
        defaults["category_routing"] = routing

    batch, sessions = create_batch(
        store,
        batch_name or "batch",
        items,
        defaults=defaults,
        source=source,
        triage_path=triage_rel,
    )
    print(f"Created batch {batch.name!r} (id={batch.id}, {len(sessions)} session(s)):")
    for s in sessions:
        lbl = s.label or s.id
        preview = s.requirement.replace("\n", " ")[:64]
        print(f"  - {s.id}  [{lbl}]  {preview}")
    print(f"\nNext:")
    print(f"  witness batch run {batch.id}   # compute Stage [1]-[2] / Stage [6] asynchronously")
    print(f"  witness inbox {batch.id}       # review ready edge cases in terminal")
    print(f"  witness ui                     # review visually in browser")
    return 0


def batch_add_command(
    batch_ref: str,
    requirement: str,
    *,
    label: str | None = None,
    repo_root: Path | None = None,
) -> int:
    store = SessionStore(Path(repo_root or Path.cwd()).resolve())
    try:
        batch, added = add_items_to_batch(store, batch_ref, [{"requirement": requirement, "label": label}])
    except (KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    sess = added[0]
    print(f"Added session {sess.id} to batch {batch.name} ({batch.id}).")
    return 0


def batch_list_command(*, repo_root: Path | None = None) -> int:
    store = SessionStore(Path(repo_root or Path.cwd()).resolve())
    batches = store.list_batches()
    if not batches:
        print("No batches queued yet.")
        return 0
    for b in batches:
        info = summarize_batch(store, b)
        c = info["counts"]
        print(
            f"{b.id}  {b.name:24s}  total={c['total']} "
            f"review={c['awaiting_human']} queued={c['queued']} "
            f"locked={c['locked']} verified={c['completed']} failed={c['failed']}"
        )
    return 0


def batch_status_command(
    batch_ref: str | None = None,
    *,
    output_format: str = "text",
    repo_root: Path | None = None,
) -> int:
    store = SessionStore(Path(repo_root or Path.cwd()).resolve())
    if batch_ref is not None:
        batch = store.load_batch(batch_ref)
        if batch is None:
            print(f"Unknown batch: {batch_ref}", file=sys.stderr)
            return 1
        info = summarize_batch(store, batch)
        if output_format == "json":
            print(json.dumps(info, indent=2))
            return 0
        c = info["counts"]
        print(
            f"Batch {batch.name} ({batch.id}) — {c['total']} total | "
            f"review={c['awaiting_human']} queued={c['queued']} "
            f"locked={c['locked']} verified={c['completed']} failed={c['failed']}"
        )
        for item in info["items"]:
            name = item.get("method_name") or item["id"]
            print(
                f"  {item['id']}  {name:24s}  {item['status']:22s}  "
                f"r{item['current_round']}/{item['max_rounds']}  {item['stage_message']}"
            )
        return 0

    batches = [summarize_batch(store, b) for b in store.list_batches()]
    standalone = [s.summary() for s in store.list_sessions() if not s.batch_id]
    if output_format == "json":
        print(json.dumps({"batches": batches, "standalone_sessions": standalone}, indent=2))
        return 0
    if not batches and not standalone:
        print("No batches or async sessions found.")
        return 0
    if batches:
        batch_list_command(repo_root=store.repo_root)
    if standalone:
        print("\nStandalone sessions:")
        for s in standalone:
            name = s.get("method_name") or s["id"]
            print(f"  {s['id']}  {name:24s}  {s['status']:22s}  {s['stage_message']}")
    return 0


def backends_command(output_format: str = "text") -> int:
    """List registered prover backends, staggered build targets, and proof synthesizers."""
    from witness.backends import list_backends, list_synthesizers

    backends_payload = [b.capabilities().to_dict() for b in list_backends()]
    synths_payload = [s.to_dict() for s in list_synthesizers()]
    if output_format == "json":
        print(json.dumps({"backends": backends_payload, "synthesizers": synths_payload}, indent=2))
        return 0

    print("Prover Backends:")
    for b in backends_payload:
        targets = ", ".join(b["supported_build_targets"]) or "(none yet)"
        flags = []
        if b["supports_symbolic_critique"]:
            flags.append("symbolic-critique")
        if b["supports_proof_synthesis"]:
            flags.append("proof-synthesis")
        if b["supports_audit_command"]:
            flags.append("audit-cmd")
        flag_str = ", ".join(flags) or "anti-cheat-only"
        print(f"  {b['name']:8s}  [{b['status']}]  targets=[{targets}]  gates=[{flag_str}]")
        if b.get("notes"):
            print(f"            {b['notes']}")
    print("\nProof Synthesizers:")
    for s in synths_payload:
        print(f"  {s['name']:12s}  backends=[{', '.join(s['supported_backends'])}]")
    return 0


def batch_run_command(
    batch_ref: str | None = None,
    *,
    concurrency: int | None = None,
    prove_only: bool = False,
    max_steps: int | None = None,
    repo_root: Path | None = None,
) -> int:
    store = SessionStore(Path(repo_root or Path.cwd()).resolve())
    target_batch_id: str | None = None
    if batch_ref is not None:
        batch = store.load_batch(batch_ref)
        if batch is None:
            print(f"Unknown batch: {batch_ref}", file=sys.stderr)
            return 1
        target_batch_id = batch.id

    workers = concurrency if concurrency is not None else _default_batch_concurrency()

    def _on_start(rec: SessionRecord) -> None:
        name = (rec.contract_summary or {}).get("method_name") or rec.label or rec.id
        action = "proving Stage [6]" if rec.status == "locked" else f"draft/critique round {rec.current_round + 1}"
        print(f"  -> {rec.id} ({name}): {action}...")

    def _on_done(rec: SessionRecord) -> None:
        name = (rec.contract_summary or {}).get("method_name") or rec.label or rec.id
        print(f"  <- {rec.id} ({name}): {rec.status} — {rec.stage_message}")

    summary = run_batch_worker(
        store,
        batch_id=target_batch_id,
        concurrency=max(1, int(workers)),
        prove_only=prove_only,
        max_steps=max_steps,
        on_step_start=_on_start,
        on_step_done=_on_done,
    )
    c = summary["counts"]
    print(
        f"\nWorker finished ({summary['steps_executed']} step(s)): "
        f"review={c['awaiting_human']} verified={c['completed']} "
        f"locked={c['locked']} failed={c['failed']} queued={c['queued']}"
    )
    if c["awaiting_human"] > 0:
        hint = f" {target_batch_id}" if target_batch_id else ""
        print(f"Run `witness inbox{hint}` to review pending edge cases (or `witness ui`).")
    return 1 if summary["interrupted"] else 0


def batch_retry_command(session_id: str, *, repo_root: Path | None = None) -> int:
    store = SessionStore(Path(repo_root or Path.cwd()).resolve())
    try:
        sess = retry_session(store, session_id)
    except (KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Session {sess.id} re-queued (status={sess.status}, max_rounds={sess.max_rounds}).")
    return 0


def batch_submit_command(
    batch_ref: str | None = None,
    *,
    stage: str = "auto",
    provider: str | None = None,
    model: str | None = None,
    wait: bool = False,
    poll_interval: float = 15.0,
    repo_root: Path | None = None,
    store: SessionStore | None = None,
    backend_impl=None,
) -> int:
    active_store = store or SessionStore(Path(repo_root or Path.cwd()).resolve())
    target_batch_id: str | None = None
    if batch_ref is not None:
        batch = active_store.load_batch(batch_ref)
        if batch is None:
            print(f"Unknown batch: {batch_ref}", file=sys.stderr)
            return 1
        target_batch_id = batch.id
    try:
        wave = submit_batch_wave(
            active_store,
            stage=stage,
            batch_id=target_batch_id,
            provider=provider,
            model=model,
            backend_impl=backend_impl,
        )
    except (ValueError, KeyError, RuntimeError) as exc:
        print(f"Error submitting wave: {exc}", file=sys.stderr)
        return 1
    print(
        f"Submitted {wave.provider} batch wave {wave.id} "
        f"(stage={wave.stage}, model={wave.model}, items={len(wave.items)}, job={wave.provider_job_id})."
    )
    if wait:
        rep = collect_batch_wave(
            active_store,
            wave.id,
            backend_impl=backend_impl,
            wait=True,
            poll_interval=poll_interval,
        )
        print(f"Wave {rep['wave_id']} -> {rep['status']} (summary={rep.get('summary') or {}})")
        return 0 if rep["status"] in ("collected", "submitted", "running") else 1
    print(f"Check progress or collect later: `witness batch collect {wave.id}`")
    return 0


def batch_collect_command(
    wave_id: str | None = None,
    *,
    wait: bool = False,
    poll_interval: float = 15.0,
    repo_root: Path | None = None,
    store: SessionStore | None = None,
    backend_impl=None,
) -> int:
    active_store = store or SessionStore(Path(repo_root or Path.cwd()).resolve())
    try:
        if wave_id is not None:
            reports = [
                collect_batch_wave(
                    active_store,
                    wave_id,
                    backend_impl=backend_impl,
                    wait=wait,
                    poll_interval=poll_interval,
                )
            ]
        else:
            reports = collect_all_active_waves(
                active_store,
                backend_impl=backend_impl,
                wait=wait,
                poll_interval=poll_interval,
            )
    except (KeyError, ValueError) as exc:
        print(f"Error collecting wave: {exc}", file=sys.stderr)
        return 1
    if not reports:
        print("No active cloud batch waves to collect.")
        return 0
    for rep in reports:
        print(
            f"Wave {rep['wave_id']}: status={rep['status']} "
            f"(provider_state={rep.get('provider_state')}) summary={rep.get('summary') or {}}"
        )
    return 0


def batch_waves_command(
    *,
    repo_root: Path | None = None,
    store: SessionStore | None = None,
) -> int:
    active_store = store or SessionStore(Path(repo_root or Path.cwd()).resolve())
    waves = active_store.list_waves()
    if not waves:
        print("No cloud batch waves recorded.")
        return 0
    for w in waves:
        print(
            f"{w.id}  [{w.status:9s}]  {w.provider:9s}  {w.stage:15s}  "
            f"items={len(w.items)}  job={w.provider_job_id}"
        )
    return 0


def batch_cancel_wave_command(
    wave_id: str,
    *,
    repo_root: Path | None = None,
    store: SessionStore | None = None,
    backend_impl=None,
) -> int:
    active_store = store or SessionStore(Path(repo_root or Path.cwd()).resolve())
    try:
        w = cancel_batch_wave(active_store, wave_id, backend_impl=backend_impl)
    except KeyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Wave {w.id} cancelled (restored waiting sessions).")
    return 0


def inbox_command(
    target: str | None = None,
    *,
    actor: str | None = None,
    verbose: bool = False,
    run_after: bool = False,
    ask=input,
    repo_root: Path | None = None,
    store: SessionStore | None = None,
) -> int:
    active_store = store or SessionStore(Path(repo_root or Path.cwd()).resolve())
    respondent = default_respondent(actor, repo_root=active_store.repo_root)

    sessions_to_review: list[SessionRecord]
    if target is not None:
        one = active_store.load_session(target)
        if one is not None:
            if one.status not in HUMAN_GATE_STATUSES:
                print(f"Session {one.id} is in status={one.status!r} (no human decision needed right now).")
                return 0
            sessions_to_review = [one]
        else:
            batch = active_store.load_batch(target)
            if batch is None:
                print(f"Unknown session or batch: {target}", file=sys.stderr)
                return 1
            sessions_to_review = active_store.inbox_sessions(batch_id=batch.id)
    else:
        sessions_to_review = active_store.inbox_sessions()

    if not sessions_to_review:
        print("Inbox clear — no sessions currently awaiting human decisions.")
        return 0

    print(f"Witness Inbox ({len(sessions_to_review)} function(s) awaiting {respondent.id}):")
    quit_requested = False

    for s_idx, sess in enumerate(sessions_to_review, 1):
        if quit_requested:
            break
        sess = active_store.load_session(sess.id) or sess
        name = (sess.contract_summary or {}).get("method_name") or sess.label or sess.id
        print(f"\n[{s_idx}/{len(sessions_to_review)}] {name} (session={sess.id}, round={sess.current_round}/{sess.max_rounds})")
        print(f"Requirement: {sess.requirement}")
        if verbose and sess.current_spec is not None:
            print("\n" + sess.current_spec.to_dafny())

        if sess.status == STATUS_AWAITING_AMBIGUITIES:
            answers: dict[str, str] = {}
            skipped_fn = False
            for q in sess.pending_ambiguities:
                print(f"\nAmbiguity: {q['question']}")
                opts = list(q.get("options", []))
                default_ans = q.get("default_assumption", opts[0] if opts else "")
                for idx, opt in enumerate(opts, 1):
                    mark = " [default]" if opt == default_ans else ""
                    print(f"  {idx}. {opt}{mark}")
                raw = ask("Choice [number / text / Enter=default / s=skip / q=quit]: ").strip()
                if raw.lower() in ("q", "quit"):
                    quit_requested = True
                    skipped_fn = True
                    break
                if raw.lower() in ("s", "skip"):
                    skipped_fn = True
                    break
                if not raw:
                    answers[q["question_id"]] = default_ans
                elif raw.isdigit() and 1 <= int(raw) <= len(opts):
                    answers[q["question_id"]] = opts[int(raw) - 1]
                else:
                    answers[q["question_id"]] = raw
            if not skipped_fn and answers:
                updated = record_ambiguities(
                    active_store,
                    sess.id,
                    answers,
                    respondent=respondent,
                    surface="cli",
                )
                print(f"-> Clarifications saved ({updated.status}).")
            continue

        if sess.status == STATUS_AWAITING_RATIFICATION:
            summary = sess.contract_summary or {}
            print(f"\nContract: {summary.get('signature', name)}")
            print("Zero adversarial edge cases were flagged for this contract.")
            if not verbose and sess.current_spec is not None:
                print("(Press 'v' to inspect the formal Dafny contract before locking.)")
            while True:
                choice = ask("Ratify — [l]ock / [r]edraft with feedback / [d]efer / [v]iew spec / [q]uit: ").strip().lower()
                if choice in ("v", "view"):
                    if sess.current_spec is not None:
                        print("\n" + sess.current_spec.to_dafny())
                    continue
                if choice in ("q", "quit"):
                    quit_requested = True
                    break
                if choice in ("d", "defer", ""):
                    print("-> Deferred for later review.")
                    break
                if choice in ("l", "lock", "y", "yes", "a", "accept"):
                    updated = ratify_session(
                        active_store,
                        sess.id,
                        approve=True,
                        respondent=respondent,
                        surface="cli",
                    )
                    print(f"-> Ratified & locked ({updated.status}).")
                    break
                if choice in ("r", "reject", "n", "no"):
                    note = ask("What should change in the redraft?: ").strip()
                    updated = ratify_session(
                        active_store,
                        sess.id,
                        approve=False,
                        note=note or None,
                        respondent=respondent,
                        surface="cli",
                    )
                    print(f"-> {updated.stage_message}")
                    break
                print("Please enter l, r, d, v, or q.")
            continue

        if sess.status == STATUS_CONFLICT_RESOLUTION:
            sess_actor = resolve_respondent_profile(sess.policy, respondent)
            snap = sess.snapshot(actor_id=sess_actor.id)
            conflicts = list(snap.get("conflicts") or [])
            print(f"CONFLICT RESOLUTION ({len(conflicts)} finding(s) have opposing verdicts):")
            if not can_resolve_conflict(sess.policy, sess_actor.id):
                print(
                    f"  Waiting for arbiter ({sess.policy.arbiter or 'owner'}) — "
                    f"{sess_actor.id} does not have arbitration authority."
                )
                continue
            for c_idx, item in enumerate(conflicts, 1):
                if quit_requested:
                    break
                print(f"\n[Conflict {c_idx}/{len(conflicts)}] {item['headline']}")
                print(f"  {item['human_concern']}")
                for r in item.get("responses") or []:
                    note_txt = f" — {r['note']!r}" if r.get("note") else ""
                    print(f"    - {r['respondent_id']} ({r.get('role') or 'reviewer'}): {r['verdict']}{note_txt}")
                while True:
                    ans = ask("Resolve — [a]ccept / [r]eject / [s]kip / [v]iew spec / [q]uit: ").strip().lower()
                    if ans in ("v", "view"):
                        if sess.current_spec is not None:
                            print("\n" + sess.current_spec.to_dafny())
                        continue
                    if ans in ("q", "quit"):
                        quit_requested = True
                        break
                    if ans in ("s", "skip", ""):
                        break
                    if ans in ("a", "accept", "y", "yes"):
                        note = ask("Arbiter note (optional, Enter to skip): ").strip() or None
                        updated = resolve_conflicts(
                            active_store,
                            sess.id,
                            [{"finding_id": item["finding_id"], "verdict": "accept", "note": note}],
                            arbiter=sess_actor,
                            surface="cli",
                        )
                        print(f"-> Conflict resolved: {updated.status} — {updated.stage_message}")
                        break
                    if ans in ("r", "reject", "n", "no"):
                        note = ask("Arbiter note / redraft reason (optional, Enter to skip): ").strip() or None
                        updated = resolve_conflicts(
                            active_store,
                            sess.id,
                            [{"finding_id": item["finding_id"], "verdict": "reject", "note": note}],
                            arbiter=sess_actor,
                            surface="cli",
                        )
                        print(f"-> Conflict resolved: {updated.status} — {updated.stage_message}")
                        break
                    print("Please enter a, r, s, v, or q.")
            continue

        if sess.status == STATUS_AWAITING_CONFIRMATION:
            sess_actor = resolve_respondent_profile(sess.policy, respondent)
            if sess.round_history:
                last_r = sess.round_history[-1]
                print(
                    f"(Prior round {last_r['round']}: {last_r['accepted_count']} accepted, "
                    f"{last_r['rejected_count']} rejected)"
                )
            snap_findings = sess.snapshot(actor_id=sess_actor.id)["pending_findings"]
            assigned_items = [
                it
                for it in snap_findings
                if is_finding_assigned_to(sess.policy, str(it.get("category") or ""), sess_actor.id)
            ]
            if len(assigned_items) < len(snap_findings):
                print(
                    f"(Showing {len(assigned_items)} of {len(snap_findings)} finding(s) assigned to {sess_actor.id}; "
                    f"remaining belong to other roles.)"
                )
            if not assigned_items:
                print(f"-> No findings assigned to {sess_actor.id} in this session.")
                continue
            total_f = len(assigned_items)
            for f_idx, item in enumerate(assigned_items, 1):
                if quit_requested:
                    break
                cur_verdict = item.get("verdict")
                if cur_verdict in ("accept", "reject"):
                    print(f"  [{f_idx}/{total_f}] already marked {cur_verdict} by {sess_actor.id}: {item['headline']}")
                    continue
                tag = " [PREVIOUSLY DEFERRED]" if cur_verdict == "defer" else ""
                qp = item.get("quorum_progress") or {}
                q_tag = f" [quorum {qp.get('accepted', 0)}/{qp.get('required', 1)}]" if qp.get("required", 1) > 1 else ""
                print(f"\n[{f_idx}/{total_f}]{tag}{q_tag} {item['headline']}")
                print(f"  {item['human_concern']}")
                other_resps = [r for r in (item.get("responses") or []) if r.get("respondent_id") != sess_actor.id]
                for r in other_resps:
                    note_txt = f" ({r['note']})" if r.get("note") else ""
                    print(f"  Other vote — {r['respondent_id']}: {r['verdict']}{note_txt}")
                while True:
                    ans = ask("[a]ccept / [r]eject / [d]efer / [v]iew spec / [q]uit: ").strip().lower()
                    if ans in ("v", "view"):
                        if sess.current_spec is not None:
                            print("\n" + sess.current_spec.to_dafny())
                        continue
                    if ans in ("q", "quit"):
                        quit_requested = True
                        break
                    if ans in ("a", "accept", "y", "yes"):
                        verdict = "accept"
                        note = None
                        break
                    if ans in ("d", "defer"):
                        verdict = "defer"
                        note = None
                        break
                    if ans in ("r", "reject", "n", "no"):
                        verdict = "reject"
                        note = ask("Why / what should happen instead? (optional, Enter to skip): ").strip() or None
                        break
                    print("Please enter a, r, d, v, or q.")

                if quit_requested:
                    break

                updated = record_decisions(
                    active_store,
                    sess.id,
                    [{"finding_id": item["finding_id"], "verdict": verdict, "note": note}],
                    respondent=sess_actor,
                    surface="cli",
                    allow_partial=True,
                )
                if updated.status != STATUS_AWAITING_CONFIRMATION:
                    print(f"-> Round {updated.current_round} updated: {updated.status} — {updated.stage_message}")
                    break

    if run_after and not quit_requested:
        print("\nRunning queued follow-up steps...")
        batch_run_command(repo_root=active_store.repo_root)
    return 0


def review_export_command(
    target: str | None = None,
    *,
    out_path: Path | None = None,
    actor: str | None = None,
    output_format: str | None = None,
    repo_root: Path | None = None,
    store: SessionStore | None = None,
) -> int:
    active_store = store or SessionStore(Path(repo_root or Path.cwd()).resolve())
    eff_fmt = (
        output_format.strip().lower()
        if output_format
        else ("html" if (out_path is not None and out_path.suffix.lower() in (".html", ".htm")) else "json")
    )
    try:
        if eff_fmt == "html":
            packet, html_text = export_review_html(
                active_store,
                target=target,
                respondent_id=actor,
                out_path=out_path,
            )
            if out_path is not None:
                print(f"Exported offline HTML review harness ({len(packet['sessions'])} session(s)) -> {out_path}")
            else:
                print(html_text)
            return 0
        packet = export_review_packet(
            active_store,
            target=target,
            respondent_id=actor,
            out_path=out_path,
        )
    except KeyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if out_path is not None:
        print(f"Exported review packet ({len(packet['sessions'])} session(s)) -> {out_path}")
    else:
        print(json.dumps(packet, indent=2))
    return 0


def review_import_command(
    packet_path: Path,
    *,
    actor: str | None = None,
    run_after: bool = False,
    reviewer_keys: Path | None = None,
    require_signed: bool = False,
    repo_root: Path | None = None,
    store: SessionStore | None = None,
) -> int:
    active_store = store or SessionStore(Path(repo_root or Path.cwd()).resolve())
    try:
        report = import_review_packet(
            active_store,
            packet_path,
            actor_override=actor,
            reviewer_keys=reviewer_keys,
            require_signed=require_signed,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error importing review packet: {exc}", file=sys.stderr)
        return 1
    sig_note = f", {report.verified_signatures} verified signature(s)" if report.verified_signatures else ""
    print(
        f"Imported review packet: {report.applied_decisions} decision(s), "
        f"{report.applied_resolutions} resolution(s), "
        f"{report.applied_ambiguities} clarification(s), "
        f"{report.applied_ratifications} ratification(s){sig_note}."
    )
    if report.stale_skipped:
        print(f"  Skipped stale session(s) (round/spec changed): {', '.join(report.stale_skipped)}")
    if report.conflicts_triggered:
        print(f"  Conflicts needing arbitration: {', '.join(report.conflicts_triggered)}")
    for err in report.errors:
        print(f"  Warning: {err}", file=sys.stderr)
    if run_after:
        batch_run_command(repo_root=active_store.repo_root)
    return 1 if report.errors and not report.sessions_updated else 0


def review_sign_command(
    packet_path: Path,
    *,
    signing_key: Path,
    actor: str | None = None,
    out_path: Path | None = None,
) -> int:
    from witness.review import sign_review_packet

    target_out = out_path or packet_path
    try:
        signed = sign_review_packet(packet_path, signing_key, reviewer_id=actor, out_path=target_out)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"Error signing review packet: {exc}", file=sys.stderr)
        return 1
    sig = signed["reviewer_signature"]
    print(
        f"Signed review packet as {sig['reviewer_id']} ({sig['algorithm']}, "
        f"fp={sig['key_fingerprint'][:16]}...) -> {target_out}"
    )
    return 0


def spec_history_command(
    spec_path: Path,
    *,
    specs_dir: Path | None = None,
    output_format: str = "text",
) -> int:
    from witness.lock import list_dependent_re_review_obligations, load_locked_spec

    try:
        locked = load_locked_spec(spec_path)
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"Error reading locked spec {spec_path}: {exc}", file=sys.stderr)
        return 1
    eff_specs_dir = specs_dir or spec_path.parent
    dependents = list_dependent_re_review_obligations(eff_specs_dir, locked.method_name)
    payload = {
        "method_name": locked.method_name,
        "spec_version": locked.spec_version,
        "content_hash": locked.content_hash,
        "previous_spec_hash": locked.previous_spec_hash,
        "confirmed_at": locked.confirmed_at,
        "confirmed_by": locked.confirmed_by,
        "history": locked.history,
        "reviewer_signatures": locked.reviewer_signatures,
        "dependents_requiring_review": dependents,
    }
    if output_format == "json":
        print(json.dumps(payload, indent=2))
        return 0
    print(f"Spec History: {locked.method_name} (v{locked.spec_version})")
    print(f"  Current hash:  {locked.content_hash}")
    if locked.previous_spec_hash:
        print(f"  Previous hash: {locked.previous_spec_hash}")
    if locked.reviewer_signatures:
        print(f"  Reviewer sigs: {len(locked.reviewer_signatures)} cryptographic signature(s)")
    if locked.history:
        print("  Prior versions:")
        for entry in locked.history:
            reason = f" — {entry['superseded_reason']}" if entry.get("superseded_reason") else ""
            print(f"    v{entry.get('spec_version')}: {str(entry.get('content_hash', ''))[:16]} ({entry.get('confirmed_at', '')}){reason}")
    else:
        print("  Prior versions: (none — initial v1)")
    if dependents:
        print("  Downstream dependents requiring re-review:")
        for dep in dependents:
            print(f"    - {dep['method_name']} (v{dep['spec_version']}, {dep['lock_path']})")
    return 0


def review_link_command(
    target: str | None = None,
    *,
    actor: str,
    role: str = "reviewer",
    categories: str | None = None,
    can_resolve_conflicts: bool = False,
    expires_days: float | None = 7.0,
    blind_votes: bool = True,
    label: str | None = None,
    host: str = "127.0.0.1",
    port: int = 7860,
    repo_root: Path | None = None,
    store: SessionStore | None = None,
) -> int:
    from witness.session import Respondent

    active_store = store or SessionStore(Path(repo_root or Path.cwd()).resolve())
    batch_id: str | None = None
    session_ids: list[str] = []
    if target is not None:
        one = active_store.load_session(target)
        if one is not None:
            session_ids = [one.id]
        else:
            batch = active_store.load_batch(target)
            if batch is None:
                print(f"Unknown session or batch: {target}", file=sys.stderr)
                return 1
            batch_id = batch.id

    cats = [c.strip().upper() for c in (categories or "").split(",") if c.strip()]
    resp = Respondent(id=actor.strip(), role=role.strip() or "reviewer", display_name=actor.strip(), categories=cats)
    rtok = create_review_token(
        active_store,
        resp,
        batch_id=batch_id,
        session_ids=session_ids,
        can_resolve_conflicts=can_resolve_conflicts,
        expires_days=expires_days,
        blind_votes=blind_votes,
        label=label,
    )
    url = format_review_url(rtok.token, host=host, port=port)
    print(f"Created scoped review link for {resp.id} (role={resp.role}):")
    print(f"  Token:   {rtok.token}")
    print(f"  URL:     {url}")
    print(f"  Expires: {rtok.expires_at or 'never'}  |  Blind votes: {'yes' if rtok.blind_votes else 'no'}")
    return 0


def review_tokens_command(
    *,
    revoke: str | None = None,
    include_revoked: bool = False,
    repo_root: Path | None = None,
    store: SessionStore | None = None,
) -> int:
    from witness.review import is_token_expired

    active_store = store or SessionStore(Path(repo_root or Path.cwd()).resolve())
    if revoke:
        ok = revoke_review_token(active_store, revoke)
        if not ok:
            print(f"Unknown review token: {revoke}", file=sys.stderr)
            return 1
        print(f"Revoked token {revoke}")
        return 0
    tokens = list_review_tokens(active_store, include_revoked=include_revoked)
    if not tokens:
        print("No review tokens issued.")
        return 0
    for t in tokens:
        scope = (
            f"sessions={','.join(t.session_ids)}"
            if t.session_ids
            else (f"batch={t.batch_id}" if t.batch_id else "all-inbox")
        )
        status = "REVOKED" if t.revoked else ("EXPIRED" if is_token_expired(t) else "ACTIVE")
        exp = t.expires_at[:10] if t.expires_at else "never"
        print(f"{t.token}  [{status}]  {t.respondent.id} ({t.respondent.role})  scope={scope}  exp={exp}  uses={t.usage_count}")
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
    draft_parser.add_argument(
        "--async",
        dest="async_queue",
        action="store_true",
        help="Enqueue into the durable async session queue instead of blocking interactively",
    )
    draft_parser.add_argument(
        "--batch",
        dest="batch_name",
        default=None,
        help="Attach an --async session to a named batch (created automatically if new)",
    )
    draft_parser.add_argument(
        "--lock-only",
        action="store_true",
        help="Stop after spec confirmation and locking (defer Stage [6] proving)",
    )
    draft_parser.add_argument(
        "--pin-examples",
        action="store_true",
        help="Pin all accepted concrete examples as explicit `ensures` clauses in the locked spec",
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
    testgen_parser.add_argument(
        "--spec",
        dest="spec_path",
        type=Path,
        default=None,
        help="Optional locked spec JSON to include pinned confirmed-example `{:test}` checks",
    )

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
    bundle_parser.add_argument(
        "--clarified-requirement",
        dest="clarified_requirement_path",
        type=Path,
        default=None,
        help="Optional clarified-requirement.json draft (human-edited, NOT formally proven) to bundle and sign",
    )
    bundle_parser.add_argument("--require-locked-specs", action="store_true", help="Fail if any input lacks specs/<Method>.locked.json")
    bundle_parser.add_argument(
        "--mutation-check",
        action="store_true",
        help="Run W-2 impl/spec mutation checks and embed signed spec_strength scores in witness-manifest.json",
    )
    bundle_parser.add_argument(
        "--allow-triage-drift",
        action="store_true",
        help="Downgrade triage.json structural mismatches (missing exports / unknown core names) to warnings",
    )
    bundle_parser.add_argument(
        "--strict-triage",
        action="store_true",
        help="Treat requirement text drift between triage.json and witness-manifest.json as an error",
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

    clarify_parser = subparsers.add_parser(
        "clarify",
        help="Draft an optional human-edited clarified-requirement.json from locked specs (is_proven=false)",
    )
    clarify_parser.add_argument("locked_paths", nargs="+", type=Path, help="One or more specs/<Name>.locked.json files")
    clarify_parser.add_argument("--out", dest="out_path", type=Path, default=None, help="Write clarified-requirement.json to this path")
    clarify_parser.add_argument("--author", default=None, help="Author/editor name recorded in provenance")
    clarify_parser.add_argument("--text", dest="edited_text", default=None, help="Explicit human-edited clarified requirement text")

    hist_parser = subparsers.add_parser(
        "spec-history",
        help="Show locked-spec version lineage, cryptographic reviewer signatures, and impacted dependents",
    )
    hist_parser.add_argument("spec_path", type=Path, help="Path to specs/<Name>.locked.json")
    hist_parser.add_argument("--specs-dir", dest="specs_dir", type=Path, default=None, help="Directory of locked specs for dependent lookup")
    hist_parser.add_argument("--format", dest="output_format", choices=("text", "json"), default="text")

    backends_parser = subparsers.add_parser(
        "backends",
        help="List registered prover backends, staggered build targets, and proof synthesizers",
    )
    backends_parser.add_argument("--format", dest="output_format", choices=("text", "json"), default="text")

    diff_parser = subparsers.add_parser(
        "diff",
        help="Show concrete Z3 distinguishing examples between two locked specs (or vs. a git ref)",
    )
    diff_parser.add_argument("spec_a", type=Path, help="Old locked spec JSON (or current spec when using --git-ref)")
    diff_parser.add_argument("spec_b", type=Path, nargs="?", default=None, help="New locked spec JSON")
    diff_parser.add_argument("--git-ref", dest="git_ref", default=None, help="Compare spec_a against git show <ref>:<spec_a>")
    diff_parser.add_argument("--format", dest="output_format", choices=("text", "markdown", "json"), default="text")

    oracle_parser = subparsers.add_parser(
        "oracle",
        help="Generate (and optionally run) a differential or contract test suite against a verified Witness oracle",
    )
    oracle_parser.add_argument("dfy_path", type=Path)
    oracle_parser.add_argument("--sut", required=True, help="Existing implementation (path.py:func, pkg.mod:func, or path.mjs#export)")
    oracle_parser.add_argument("--target", choices=("py", "ts"), default="py")
    oracle_parser.add_argument("--mode", choices=("exact", "contract"), default="exact")
    oracle_parser.add_argument("--spec", dest="spec_path", type=Path, default=None, help="Optional locked spec JSON")
    oracle_parser.add_argument("--out", dest="out_dir", type=Path, default=None, help="Output directory (default: dist/oracle)")
    oracle_parser.add_argument("--cases-jsonl", dest="cases_jsonl", type=Path, default=None, help="Optional synthetic input JSONL file")
    oracle_parser.add_argument("--trials", type=int, default=100)
    oracle_parser.add_argument("--seed", type=int, default=42)
    oracle_parser.add_argument("--run", action="store_true", help="Run the generated oracle test suite immediately")

    bundle_verify_parser = subparsers.add_parser(
        "bundle-verify", help="Verify a Witness JVM or .NET bundle's hashes, purity scan, and Sigstore signature"
    )
    bundle_verify_parser.add_argument("bundle_dir", type=Path)
    bundle_verify_parser.add_argument("--public-key", dest="public_key", type=Path, default=None, help="Pinned Ed25519 public key PEM")
    bundle_verify_parser.add_argument("--allow-unsigned", action="store_true")
    bundle_verify_parser.add_argument(
        "--allow-triage-drift",
        action="store_true",
        help="Downgrade triage.json structural mismatches to warnings",
    )
    bundle_verify_parser.add_argument(
        "--strict-triage",
        action="store_true",
        help="Treat requirement text drift between triage.json and witness-manifest.json as an error",
    )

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
    ui_parser.add_argument("--no-presenter", action="store_true", help="Disable plain-English finding presentation in Web UI")

    batch_parser = subparsers.add_parser(
        "batch", help="Manage asynchronous verification batches (queue, schedule, run, status)"
    )
    batch_sub = batch_parser.add_subparsers(dest="batch_action", required=True)

    b_create = batch_sub.add_parser("create", help="Create a batch from requirements, batch.toml, or triage.json")
    b_create.add_argument("requirements", nargs="*", help="One or more plain-English requirements")
    b_create.add_argument("--name", default=None, help="Human-readable batch name")
    b_create.add_argument("--from-toml", dest="from_toml", type=Path, default=None, help="Load batch from TOML manifest")
    b_create.add_argument("--from-triage", dest="from_triage", type=Path, default=None, help="Load verifiable_core from triage.json")
    b_create.add_argument("--critique-mode", choices=("concrete", "symbolic", "hybrid"), default=None)
    b_create.add_argument("--max-rounds", type=int, default=None)
    b_create.add_argument("--two-step", action="store_true")
    b_create.add_argument("--no-export-tests", dest="export_tests", action="store_false", default=True)
    b_create.add_argument("--build-target", dest="build_targets", action="append", choices=SUPPORTED_TARGETS, default=None)
    b_create.add_argument("--lock-only", action="store_true", help="Defer Stage [6] proof synthesis after confirmation")
    b_create.add_argument("--provider", choices=CLI_PROVIDER_CHOICES, default=None)
    b_create.add_argument("--quorum", type=int, default=None, help="Required approvals per finding (multi-interviewee)")
    b_create.add_argument("--respondent", dest="respondents", action="append", default=None, help="Add respondent id[:role[:A,B]] (repeatable)")
    b_create.add_argument("--arbiter", default=None, help="Arbiter user ID for resolving respondent conflicts")
    b_create.add_argument("--route", dest="routes", action="append", default=None, help="Category routing CAT=id_or_role,... (e.g. B=legal,eng)")

    b_add = batch_sub.add_parser("add", help="Append a requirement to an existing batch")
    b_add.add_argument("batch_id", help="Batch ID or name")
    b_add.add_argument("requirement", help="Plain-English requirement")
    b_add.add_argument("--label", default=None, help="Optional function/component label")

    batch_sub.add_parser("list", help="List all batches")

    b_status = batch_sub.add_parser("status", help="Inspect batch and session statuses")
    b_status.add_argument("batch_id", nargs="?", default=None, help="Optional batch ID or name")
    b_status.add_argument("--format", dest="output_format", choices=("text", "json"), default="text")

    b_run = batch_sub.add_parser("run", help="Execute pending compute steps (human-gate-first)")
    b_run.add_argument("batch_id", nargs="?", default=None, help="Optional batch ID or name (default: all batches)")
    b_run.add_argument("--concurrency", type=int, default=None, help="Worker concurrency (default: 1 for local, 3 for cloud)")
    b_run.add_argument("--prove-only", action="store_true", help="Run Stage [6] on locked specs (including --lock-only items)")
    b_run.add_argument("--max-steps", type=int, default=None, help="Stop after at most N compute steps")

    b_retry = batch_sub.add_parser("retry", help="Re-queue a failed session for another attempt")
    b_retry.add_argument("session_id", help="Session ID to retry")

    b_sub = batch_sub.add_parser("submit", help="Submit eligible sessions to a 50%%-off cloud Provider Batch API wave")
    b_sub.add_argument("batch_id", nargs="?", default=None, help="Optional batch ID or name")
    b_sub.add_argument("--stage", choices=SUPPORTED_WAVE_STAGES, default="auto")
    b_sub.add_argument("--provider", choices=SUPPORTED_BATCH_PROVIDERS, default=None)
    b_sub.add_argument("--model", default=None)
    b_sub.add_argument("--wait", action="store_true", help="Poll until wave completes and run local gates")
    b_sub.add_argument("--poll-interval", type=float, default=15.0)

    b_col = batch_sub.add_parser("collect", help="Poll cloud batch wave(s) and run local Dafny/Z3 gates on results")
    b_col.add_argument("wave_id", nargs="?", default=None, help="Optional wave ID (default: all active waves)")
    b_col.add_argument("--wait", action="store_true", help="Wait until wave finishes")
    b_col.add_argument("--poll-interval", type=float, default=15.0)

    batch_sub.add_parser("waves", help="List cloud Provider Batch API waves")

    b_cwave = batch_sub.add_parser("cancel-wave", help="Cancel a cloud batch wave and restore session states")
    b_cwave.add_argument("wave_id", help="Wave ID to cancel")

    inbox_parser = subparsers.add_parser(
        "inbox", help="Review all sessions awaiting human decisions, ambiguities, ratification, or conflicts"
    )
    inbox_parser.add_argument("target", nargs="?", default=None, help="Optional batch ID/name or session ID")
    inbox_parser.add_argument("--as", dest="actor", default=None, help="Respondent actor identifier")
    inbox_parser.add_argument("--verbose", action="store_true", help="Show formal Dafny contracts during review")
    inbox_parser.add_argument("--run-after", action="store_true", help="Run follow-up draft/proof steps after finishing inbox review")

    review_parser = subparsers.add_parser(
        "review", help="Multi-interviewee review packets, scoped review links, and conflict resolution"
    )
    review_sub = review_parser.add_subparsers(dest="review_action", required=True)

    rev_exp = review_sub.add_parser("export", help="Export a portable JSON review packet or offline single-file HTML harness")
    rev_exp.add_argument("target", nargs="?", default=None, help="Optional batch ID/name or session ID")
    rev_exp.add_argument("--out", dest="out_path", type=Path, default=None, help="Write output to this file (.html auto-selects offline HTML)")
    rev_exp.add_argument("--format", dest="output_format", choices=("json", "html"), default=None, help="Output format: json (default) or standalone offline html")
    rev_exp.add_argument("--for", dest="actor", default=None, help="Filter packet to items assigned to this respondent")

    rev_imp = review_sub.add_parser("import", help="Import decisions from a completed JSON review packet")
    rev_imp.add_argument("packet_path", type=Path, help="Path to review packet JSON")
    rev_imp.add_argument("--as", dest="actor", default=None, help="Override respondent actor ID")
    rev_imp.add_argument("--reviewer-keys", dest="reviewer_keys", type=Path, default=None, help="JSON key registry or directory of <id>.pub.pem keys")
    rev_imp.add_argument("--require-signed", action="store_true", help="Fail closed unless packet carries a verified reviewer_signature")
    rev_imp.add_argument("--run-after", action="store_true", help="Run follow-up draft/proof steps after importing")

    rev_sign = review_sub.add_parser("sign", help="Cryptographically sign a completed review packet with a reviewer key")
    rev_sign.add_argument("packet_path", type=Path, help="Path to review response JSON")
    rev_sign.add_argument("--signing-key", dest="signing_key", type=Path, required=True, help="Reviewer Ed25519 or ECDSA P-256 private key PEM")
    rev_sign.add_argument("--as", dest="actor", default=None, help="Reviewer ID recorded in signature")
    rev_sign.add_argument("--out", dest="out_path", type=Path, default=None, help="Output signed JSON path (default: overwrite input)")

    rev_link = review_sub.add_parser("link", help="Create a scoped Web UI review token URL for a respondent")
    rev_link.add_argument("target", nargs="?", default=None, help="Optional batch ID/name or session ID")
    rev_link.add_argument("--for", dest="actor", required=True, help="Respondent actor ID")
    rev_link.add_argument("--role", default="reviewer", help="Respondent role (default: reviewer)")
    rev_link.add_argument("--categories", default=None, help="Optional category filter (e.g. B,C)")
    rev_link.add_argument("--arbiter", action="store_true", help="Allow resolving conflicts under this link")
    rev_link.add_argument("--expires-days", type=float, default=7.0, help="Days until link expires (0 = no expiry; default: 7)")
    rev_link.add_argument("--no-blind-votes", action="store_true", help="Show peer reviewer votes before submitting")
    rev_link.add_argument("--label", default=None, help="Optional human note for this link (e.g. 'Legal signoff')")
    rev_link.add_argument("--host", default="127.0.0.1")
    rev_link.add_argument("--port", type=int, default=7860)

    rev_toks = review_sub.add_parser("tokens", help="List or revoke scoped Web UI review tokens")
    rev_toks.add_argument("--revoke", default=None, help="Revoke a specific token string")
    rev_toks.add_argument("--all", dest="include_revoked", action="store_true", help="Include revoked tokens")

    rev_res = review_sub.add_parser("resolve", help="Resolve respondent conflicts for a session")
    rev_res.add_argument("session_id", help="Session ID in conflict_resolution")
    rev_res.add_argument("--as", dest="actor", default=None, help="Arbiter actor ID")
    rev_res.add_argument("--verbose", action="store_true")
    rev_res.add_argument("--run-after", action="store_true")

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
            clarified_requirement_path=args.clarified_requirement_path,
            require_locked_specs=args.require_locked_specs,
            mutation_check=args.mutation_check,
            allow_triage_drift=args.allow_triage_drift,
            strict_triage=args.strict_triage,
        )
    if args.command == "oracle":
        return oracle_command(
            args.dfy_path,
            sut=args.sut,
            target=args.target,
            mode=args.mode,
            spec_path=args.spec_path,
            out_dir=args.out_dir,
            cases_jsonl=args.cases_jsonl,
            trials=args.trials,
            seed=args.seed,
            run=args.run,
        )
    if args.command == "diff":
        return diff_command(
            args.spec_a,
            args.spec_b,
            git_ref=args.git_ref,
            output_format=args.output_format,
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
    if args.command == "clarify":
        return clarify_command(
            args.locked_paths,
            out_path=args.out_path,
            author=args.author,
            edited_text=args.edited_text,
        )
    if args.command == "spec-history":
        return spec_history_command(
            args.spec_path,
            specs_dir=args.specs_dir,
            output_format=args.output_format,
        )
    if args.command == "backends":
        return backends_command(output_format=args.output_format)
    if args.command == "bundle-verify":
        return bundle_verify_command(
            args.bundle_dir,
            public_key=args.public_key,
            allow_unsigned=args.allow_unsigned,
            allow_triage_drift=args.allow_triage_drift,
            strict_triage=args.strict_triage,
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
        return testgen_command(
            args.dfy_path,
            mode=args.mode,
            method_name=args.method_name,
            out_path=args.out_path,
            spec_path=args.spec_path,
        )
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
        if getattr(args, "no_presenter", False):
            os.environ["WITNESS_NO_PRESENTER"] = "1"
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
            async_queue=args.async_queue,
            batch_name=args.batch_name,
            lock_only=args.lock_only,
            pin_examples=args.pin_examples,
        )
    if args.command == "batch":
        if args.batch_action == "create":
            return batch_create_command(
                args.requirements,
                name=args.name,
                from_toml=args.from_toml,
                from_triage=args.from_triage,
                critique_mode=args.critique_mode,
                max_rounds=args.max_rounds,
                two_step=args.two_step,
                export_tests=args.export_tests,
                build_targets=args.build_targets,
                lock_only=args.lock_only,
                provider=args.provider,
                quorum=args.quorum,
                respondents=args.respondents,
                arbiter=args.arbiter,
                routes=args.routes,
            )
        if args.batch_action == "add":
            return batch_add_command(args.batch_id, args.requirement, label=args.label)
        if args.batch_action == "list":
            return batch_list_command()
        if args.batch_action == "status":
            return batch_status_command(args.batch_id, output_format=args.output_format)
        if args.batch_action == "run":
            return batch_run_command(
                args.batch_id,
                concurrency=args.concurrency,
                prove_only=args.prove_only,
                max_steps=args.max_steps,
            )
        if args.batch_action == "retry":
            return batch_retry_command(args.session_id)
        if args.batch_action == "submit":
            return batch_submit_command(
                args.batch_id,
                stage=args.stage,
                provider=args.provider,
                model=args.model,
                wait=args.wait,
                poll_interval=args.poll_interval,
            )
        if args.batch_action == "collect":
            return batch_collect_command(
                args.wave_id,
                wait=args.wait,
                poll_interval=args.poll_interval,
            )
        if args.batch_action == "waves":
            return batch_waves_command()
        if args.batch_action == "cancel-wave":
            return batch_cancel_wave_command(args.wave_id)
    if args.command == "inbox":
        return inbox_command(
            args.target,
            actor=args.actor,
            verbose=args.verbose,
            run_after=args.run_after,
        )
    if args.command == "review":
        if args.review_action == "export":
            return review_export_command(
                args.target,
                out_path=args.out_path,
                actor=args.actor,
                output_format=args.output_format,
            )
        if args.review_action == "import":
            return review_import_command(
                args.packet_path,
                actor=args.actor,
                run_after=args.run_after,
                reviewer_keys=args.reviewer_keys,
                require_signed=args.require_signed,
            )
        if args.review_action == "sign":
            return review_sign_command(
                args.packet_path,
                signing_key=args.signing_key,
                actor=args.actor,
                out_path=args.out_path,
            )
        if args.review_action == "link":
            exp_val = None if (args.expires_days is not None and args.expires_days <= 0) else args.expires_days
            return review_link_command(
                args.target,
                actor=args.actor,
                role=args.role,
                categories=args.categories,
                can_resolve_conflicts=args.arbiter,
                expires_days=exp_val,
                blind_votes=not args.no_blind_votes,
                label=args.label,
                host=args.host,
                port=args.port,
            )
        if args.review_action == "tokens":
            return review_tokens_command(revoke=args.revoke, include_revoked=args.include_revoked)
        if args.review_action == "resolve":
            return inbox_command(
                args.session_id,
                actor=args.actor,
                verbose=args.verbose,
                run_after=args.run_after,
            )

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
