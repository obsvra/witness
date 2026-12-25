"""Optional HMAC-signed webhook notifications (User Harness Phase D).

Strictly opt-in and zero-telemetry by default: nothing is sent unless
`WITNESS_WEBHOOK_URL` (or an explicit `url`) is configured. Always fail-soft
so notification issues never block verification or human-review workflows.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

SUPPORTED_WEBHOOK_EVENTS = (
    "session.awaiting_confirmation",
    "session.conflict_resolution",
    "session.locked",
    "session.completed",
    "session.failed",
    "review.deferred",
)


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sign_webhook_payload(body: bytes, secret: str) -> str:
    """Return `sha256=<hex>` HMAC-SHA256 signature over raw UTF-8 body bytes."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(body: bytes, signature_header: str, secret: str) -> bool:
    """Constant-time verification of `X-Witness-Signature-256`."""
    if not signature_header or not secret:
        return False
    expected = sign_webhook_payload(body, secret)
    return hmac.compare_digest(expected, signature_header.strip())


def webhook_event_enabled(event: str, *, allowed_events: str | None = None) -> bool:
    """Check whether `event` passes `WITNESS_WEBHOOK_EVENTS` allowlist (empty = all)."""
    raw = os.environ.get("WITNESS_WEBHOOK_EVENTS", "") if allowed_events is None else allowed_events
    tokens = [t.strip() for t in raw.split(",") if t.strip()]
    if not tokens:
        return True
    return event in tokens


def _post_webhook(target_url: str, event: str, body: bytes, secret: str, timeout: float) -> bool:
    headers = {
        "Content-Type": "application/json",
        "X-Witness-Event": event,
    }
    if secret:
        headers["X-Witness-Signature-256"] = sign_webhook_payload(body, secret)
    req = urllib.request.Request(target_url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= int(getattr(resp, "status", 200)) < 300
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, TimeoutError, ValueError):
        return False


def emit_webhook_event(
    event: str,
    payload: dict[str, Any],
    *,
    url: str | None = None,
    secret: str | None = None,
    allowed_events: str | None = None,
    async_send: bool = True,
    timeout: float = 5.0,
) -> bool:
    """Emit an optional webhook event. Returns False immediately when disabled or filtered."""
    target_url = (os.environ.get("WITNESS_WEBHOOK_URL", "") if url is None else url).strip()
    if not target_url:
        return False
    if not webhook_event_enabled(event, allowed_events=allowed_events):
        return False

    signing_secret = (os.environ.get("WITNESS_WEBHOOK_SECRET", "") if secret is None else secret).strip()
    envelope = {
        "event": event,
        "timestamp": _utc_iso(),
        "payload": payload,
    }
    body = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    if async_send:
        t = threading.Thread(
            target=_post_webhook,
            args=(target_url, event, body, signing_secret, timeout),
            daemon=True,
        )
        t.start()
        return True
    return _post_webhook(target_url, event, body, signing_secret, timeout)
