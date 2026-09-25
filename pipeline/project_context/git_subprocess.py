from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from pathlib import Path

_AUTH_MARKERS = (
    "authentication failed",
    "authentication required",
    "authorization failed",
    "could not read username",
    "could not read password",
    "terminal prompts disabled",
    "permission denied (publickey",
    "http basic: access denied",
    "fatal: authentication",
)


def noninteractive_git_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GCM_INTERACTIVE": "Never",
            "GIT_ASKPASS": "/bin/false",
            "SSH_ASKPASS": "/bin/false",
            "GIT_SSH_COMMAND": "ssh -oBatchMode=yes -oStrictHostKeyChecking=accept-new",
        }
    )
    return env


def offline_git_env() -> dict[str, str]:
    """Return a Git environment that forbids transport and lazy object fetching.

    GIT_ALLOW_PROTOCOL="" is supported by the oldest Git in the runtime lane and
    prevents all transport helpers from being invoked. GIT_NO_LAZY_FETCH is
    additionally set for newer Git versions that understand it. Semantic and
    audit stages must use this environment for every Git object read.
    """

    env = noninteractive_git_env()
    env.update(
        {
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_PROTOCOL_FROM_USER": "0",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_OPTIONAL_LOCKS": "0",
        }
    )
    return env


def run_git_offline(
    args: Sequence[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    text: bool = True,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args),
        cwd=cwd,
        capture_output=True,
        text=text,
        timeout=timeout_seconds,
        check=False,
        env=offline_git_env(),
    )


def git_transport_unavailable(stderr: str | bytes | None) -> bool:
    if stderr is None:
        return False
    text = stderr.decode(errors="replace") if isinstance(stderr, bytes) else stderr
    lowered = text.lower()
    if "repository" in lowered and "not found" in lowered:
        return True
    markers = (
        "maximum (20) redirects followed",
        "could not resolve host",
        "failed to connect",
        "connection timed out",
        "connection reset",
        "connection refused",
        "the requested url returned error: 50",
        "unable to access",
    )
    return any(marker in lowered for marker in markers)


def git_auth_required(stderr: str | bytes | None) -> bool:
    if stderr is None:
        return False
    text = stderr.decode(errors="replace") if isinstance(stderr, bytes) else stderr
    lowered = text.lower()
    return any(marker in lowered for marker in _AUTH_MARKERS)


def run_git(
    args: Sequence[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    text: bool = True,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args),
        cwd=cwd,
        capture_output=True,
        text=text,
        timeout=timeout_seconds,
        check=False,
        env=noninteractive_git_env(),
    )
