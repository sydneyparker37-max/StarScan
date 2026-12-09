"""Run an external scanner without ever involving a shell.

Every scanner process goes through :func:`run_tool`, which exists so that the
properties the design document demands of a scanner wrapper are enforced in one
place rather than remembered in each wrapper:

* ``shell=False`` with an explicit argv list. A hostname or a service banner can
  therefore never become a command: there is no string interpolation to get
  wrong, and no quoting to escape.
* A scrubbed environment. The tool inherits ``PATH``/``HOME``/locale and nothing
  else, so the operator token and the database URL in the app's own environment
  are not handed to nmap or testssl.sh (or to anything they spawn).
* A dedicated process group that is killed as a whole on timeout, so a hung
  scanner cannot outlive the job that started it.
* Bounded stdout/stderr, so a runaway scan cannot exhaust memory in the worker.

Timeouts and refusals become :class:`ScannerError` subclasses; the job runner
turns those into a failed job with a stable error string and stores nothing.

``should_abort`` is polled while the tool runs, so engaging the kill switch
stops a scan that is already in flight (design doc 4.5) instead of waiting for
the tool to finish on its own.
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from typing import Callable

from app.ratelimit import EngagementLimiter, LimiterAborted, LimiterTimeout

logger = logging.getLogger(__name__)

# Nothing in the app's environment belongs in a scanner's environment except
# what a normal login shell would provide.
_PASSTHROUGH = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TZ")
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_MAX_STDERR_BYTES = 8192


class ScannerError(RuntimeError):
    """Base class for "the tool could not do its job"."""


class ScannerUnavailable(ScannerError):
    """The configured binary is missing or not executable."""


class ScannerTimeout(ScannerError):
    """The tool did not finish inside the job's budget."""


class ScannerFailed(ScannerError):
    """The tool ran and reported failure."""


class ScannerAborted(ScannerError):
    """The operator stopped all scanning while this tool was running."""


@dataclass(frozen=True)
class ToolResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def resolve_binary(configured: str) -> str | None:
    """Resolve a configured binary to an executable path, or ``None``.

    An absolute or relative path is used as given (containers put tools in fixed
    places); a bare name is looked up on ``PATH``.
    """

    name = (configured or "").strip()
    if not name:
        return None
    if os.sep in name:
        if os.path.isfile(name) and os.access(name, os.X_OK):
            return name
        return None
    return shutil.which(name)


def _scanner_env() -> dict[str, str]:
    env = {key: os.environ[key] for key in _PASSTHROUGH if key in os.environ}
    env.setdefault("PATH", _DEFAULT_PATH)
    return env


def run_tool(
    argv: list[str] | tuple[str, ...],
    *,
    timeout: float,
    max_output_bytes: int = 8_000_000,
    cwd: str | None = None,
    should_abort: Callable[[], bool] | None = None,
    poll_interval: float = 1.0,
    limiter: EngagementLimiter | None = None,
) -> ToolResult:
    """Execute ``argv`` and capture its output. Raises :class:`ScannerError`.

    ``should_abort`` is asked once every ``poll_interval`` seconds while the tool
    runs; a True answer kills the process group and raises :class:`ScannerAborted`.
    A probe that raises keeps the scan going: the switch lives in the database,
    and a transient read error must not be mistaken for an operator decision.

    ``limiter`` is the engagement's ceiling. When it is present, the process
    waits for both a scanner slot and a rate token before it starts, and the
    slot is released however the tool ends. Waiting honours ``should_abort``:
    a job parked behind a full slot still stops when the operator stops.
    """

    if not argv:
        raise ScannerFailed("Empty command line")
    args = [str(part) for part in argv]

    if limiter is None:
        return _run_tool_process(
            args,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
            cwd=cwd,
            should_abort=should_abort,
            poll_interval=poll_interval,
        )

    try:
        with limiter.slot(should_abort=should_abort):
            limiter.acquire(should_abort=should_abort)
            return _run_tool_process(
                args,
                timeout=timeout,
                max_output_bytes=max_output_bytes,
                cwd=cwd,
                should_abort=should_abort,
                poll_interval=poll_interval,
            )
    except LimiterAborted as exc:
        raise ScannerAborted(str(exc)) from None
    except LimiterTimeout as exc:
        raise ScannerTimeout(str(exc)) from None


def _run_tool_process(
    args: list[str],
    *,
    timeout: float,
    max_output_bytes: int,
    cwd: str | None,
    should_abort: Callable[[], bool] | None,
    poll_interval: float,
) -> ToolResult:
    try:
        process = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_scanner_env(),
            cwd=cwd,
            start_new_session=True,  # own process group, killed as a unit below
            close_fds=True,
        )
    except FileNotFoundError as exc:
        raise ScannerUnavailable(f"{args[0]} is not installed") from exc
    except PermissionError as exc:
        raise ScannerUnavailable(f"{args[0]} is not executable") from exc

    label = os.path.basename(args[0])
    deadline = time.monotonic() + max(0.0, float(timeout))
    # communicate() may be retried after a timeout without losing output, so this
    # loop is both the deadline and the abort poll.
    wait = max(0.05, min(float(poll_interval), 1.0))

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _kill_group(process)
            _drain(process)
            raise ScannerTimeout(
                f"{label} exceeded the {int(timeout)}s budget and was killed"
            )
        try:
            stdout, stderr = process.communicate(timeout=min(wait, remaining))
            break
        except subprocess.TimeoutExpired:
            if should_abort is not None and _abort_requested(should_abort):
                _kill_group(process)
                _drain(process)
                raise ScannerAborted(
                    f"{label} was stopped mid-run: all scanning was cancelled"
                ) from None

    return ToolResult(
        argv=tuple(args),
        returncode=process.returncode,
        stdout=stdout[:max_output_bytes].decode("utf-8", "replace"),
        stderr=stderr[-_MAX_STDERR_BYTES:].decode("utf-8", "replace"),
    )


def _abort_requested(should_abort: Callable[[], bool]) -> bool:
    try:
        return bool(should_abort())
    except Exception:  # the probe's own failure is reported where it happened
        logger.warning("kill-switch probe failed; letting the scan continue", exc_info=True)
        return False


def _drain(process: subprocess.Popen) -> tuple[bytes, bytes]:
    try:
        return process.communicate(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover - SIGKILL ignored
        return b"", b""


def _kill_group(process: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):  # pragma: no cover - raced
        process.kill()
