"""Wall-clock timing instrumentation for the draft pipeline.

Added per direct request (2026-08-24) to get real data on where time
actually goes, rather than inferring it from what's been directly
observed so far (OpenRouter congestion, Dafny verification scaling
with spec complexity). Especially relevant given this runs on real
laptop hardware (M1 MacBook Pro, 16GB RAM), not production-grade
compute -- worth knowing which steps are network-bound (more
parallelism won't help) versus local-compute-bound (genuinely could
parallelize, e.g. the per-finding verification-gate loop, which today
runs one Dafny subprocess at a time) before investing in either.

Logged to .witness-logs/timings.jsonl, deliberately NOT git-tracked
(unlike confirmations.jsonl, which is real human judgment and stays
tracked per earlier decision) -- this is machine-specific operational
telemetry. Losing it only loses trend history, and committing timing
data from one specific laptop into a shared repo could actively
mislead a reader running on different hardware. Revisit if that
reasoning turns out wrong.
"""

from __future__ import annotations

import json
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_TIMING_LOG = Path(__file__).resolve().parent.parent / ".witness-logs" / "timings.jsonl"


@dataclass
class StageTiming:
    name: str
    seconds: float


@dataclass
class RunTimer:
    """Collects named stage timings across one `witness draft` run and
    logs them together as a single record when the run finishes,
    whatever the outcome (success, syntax failure, rejection, or
    stage-6 exhaustion) -- call write() in a finally block so a run
    that fails partway through still contributes real data."""

    log_path: Path = DEFAULT_TIMING_LOG
    stages: list[StageTiming] = field(default_factory=list)

    @contextmanager
    def stage(self, name: str):
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed = time.monotonic() - start
            self.stages.append(StageTiming(name=name, seconds=round(elapsed, 2)))
            print(f"  [{name}: {elapsed:.1f}s]")

    def write(self) -> None:
        if not self.stages:
            return
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "stages": [{"name": s.name, "seconds": s.seconds} for s in self.stages],
            "total_seconds": round(sum(s.seconds for s in self.stages), 2),
        }
        with open(self.log_path, "a") as f:
            f.write(json.dumps(record) + "\n")
