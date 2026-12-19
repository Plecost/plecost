"""Brute-force resume state (schema 1), shared by BruteForceModule and BruteModule.

One ResumeState hangs on ScanContext.brute_resume. Counters only move on a
definite answer and only as a contiguous prefix, so a retried or skipped
attempt is redone on resume. Plaintext passwords are never written.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from plecost.engine.context import ScanContext

SCHEMA = 1
FLUSH_EVERY = 10


@dataclass
class ResumeState:
    target: str
    passwords_sha256: str
    progress: dict[str, dict[str, int]] = field(default_factory=dict)  # vector -> user -> attempts done
    found: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # vector -> (user, masked password)
    path: Path | None = None
    _pending: int = 0

    def done(self, vector: str, user: str, count: int) -> None:
        """Record that the first `count` passwords of `user` have a definite answer."""
        self.progress.setdefault(vector, {})[user] = count
        self._pending += 1
        if self._pending >= FLUSH_EVERY:
            self.flush()

    def start_index(self, vector: str, user: str) -> int:
        return self.progress.get(vector, {}).get(user, 0)

    def add_found(self, vector: str, user: str, masked: str) -> None:
        self.found.setdefault(vector, []).append((user, masked))
        self.flush()

    def flush(self) -> None:
        self._pending = 0
        if self.path is not None:
            save_state(self.path, self)


def passwords_digest(passwords: list[str]) -> str:
    """sha256 hex of '\\n'.join(passwords)."""
    return hashlib.sha256("\n".join(passwords).encode("utf-8")).hexdigest()


def load_state(path: Path, target: str, passwords_sha256: str) -> ResumeState | None:
    """None when the file is missing or unreadable, or its target or password hash differs."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if raw["schema"] != SCHEMA or raw["target"] != target or raw["passwords_sha256"] != passwords_sha256:
            return None
        progress = {v: {str(u): int(n) for u, n in users.items()} for v, users in raw["progress"].items()}
        found = {v: [(str(u), str(p)) for u, p in pairs] for v, pairs in raw["found"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return ResumeState(target, passwords_sha256, progress, found, path)


def save_state(path: Path, state: ResumeState) -> None:
    """Atomic (mkstemp in the same dir + os.replace), mode 0600; never writes plaintext passwords."""
    doc = {
        "schema": SCHEMA,
        "target": state.target,
        "passwords_sha256": state.passwords_sha256,
        "progress": state.progress,
        "found": state.found,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def open_resume(ctx: ScanContext, passwords: list[str]) -> ResumeState | None:
    """The state shared by every brute module of this scan, or None when resume is off.

    No awaits here, so the first caller creates it and the second reuses it.
    """
    if not ctx.opts.brute_force_resume:
        return None
    digest = passwords_digest(passwords)
    if ctx.brute_resume is not None:
        return ctx.brute_resume if ctx.brute_resume.passwords_sha256 == digest else None
    path = Path(ctx.opts.brute_force_resume)
    state = load_state(path, ctx.url, digest)
    if state is None:
        if path.exists():
            ctx.add_error("brute_force", str(path), "resume state does not match target or password list; starting over", "exception")
        state = ResumeState(ctx.url, digest, path=path)
    ctx.brute_resume = state
    return state
