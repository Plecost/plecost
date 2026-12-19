"""Brute-force resume state (schema 1). Stub: PC-E implements the bodies."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ResumeState:
    target: str
    passwords_sha256: str
    progress: dict[str, dict[str, int]] = field(default_factory=dict)  # vector -> user -> attempts done
    found: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # vector -> (user, masked password)


def passwords_digest(passwords: list[str]) -> str:
    """sha256 hex of '\\n'.join(passwords)."""
    raise NotImplementedError


def load_state(path: Path, target: str, passwords_sha256: str) -> ResumeState | None:
    """None when the file is missing, or its target or password hash differs."""
    raise NotImplementedError


def save_state(path: Path, state: ResumeState) -> None:
    """Atomic (tmp + os.replace), mode 0600; never writes plaintext passwords."""
    raise NotImplementedError
