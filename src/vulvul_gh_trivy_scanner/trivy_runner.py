import logging
import subprocess
import time
from pathlib import Path

from .logging_utils import log_event, sanitize_lines
from .subprocess_utils import run_checked_capture, stream_command_lines, tail_lines


TRIVY_IMAGE = "aquasec/trivy:0.69.3"
TRIVY_CACHE_VOLUME = "trivy-cache"
TRIVY_WORK_DIR = "/work"
TRIVY_OUTPUT_DIR = "/out"
TRIVY_CACHE_DIR = "/root/.cache"
TRIVY_DEFAULT_SKIP_DIRS = (
    ".git",
    "node_modules",
    ".venv",
    "venv",
    ".tox",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
)


class TrivyRuntimeError(RuntimeError):
    pass


def warmup_trivy_vuln_db(*, timeout_sec: int = 300) -> None:
    """
    Shared cache volume に対して脆弱性 DB の warm-up を 1 回だけ実行する。
    """
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{TRIVY_CACHE_VOLUME}:{TRIVY_CACHE_DIR}",
        TRIVY_IMAGE,
        "image",
        "--download-db-only",
        "--no-progress",
    ]
    started_at = time.monotonic()
    log_event(
        logging.INFO,
        event="trivy_db_warmup_started",
        phase="trivy_db_warmup",
        cache_volume=TRIVY_CACHE_VOLUME,
        image=TRIVY_IMAGE,
        timeout_sec=timeout_sec,
    )

    try:
        run_checked_capture(cmd, timeout=timeout_sec)
    except subprocess.CalledProcessError as exc:
        log_event(
            logging.ERROR,
            event="trivy_db_warmup_failed",
            phase="trivy_db_warmup",
            cache_volume=TRIVY_CACHE_VOLUME,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            exit_code=exc.returncode,
            image=TRIVY_IMAGE,
            reason="trivy db warm-up failed",
            stderr_tail=_stderr_tail_from_exception(exc),
        )
        raise
    except subprocess.TimeoutExpired as exc:
        log_event(
            logging.ERROR,
            event="trivy_db_warmup_failed",
            phase="trivy_db_warmup",
            cache_volume=TRIVY_CACHE_VOLUME,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            exit_code=None,
            image=TRIVY_IMAGE,
            reason="trivy db warm-up timed out",
            stderr_tail=_stderr_tail_from_exception(exc),
        )
        raise
    except FileNotFoundError as exc:
        runtime_error = TrivyRuntimeError(str(exc))
        log_event(
            logging.ERROR,
            event="trivy_db_warmup_failed",
            phase="trivy_db_warmup",
            cache_volume=TRIVY_CACHE_VOLUME,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            exit_code=None,
            image=TRIVY_IMAGE,
            reason=str(runtime_error),
            stderr_tail=[],
        )
        raise runtime_error from exc

    log_event(
        logging.INFO,
        event="trivy_db_warmup_succeeded",
        phase="trivy_db_warmup",
        cache_volume=TRIVY_CACHE_VOLUME,
        duration_ms=int((time.monotonic() - started_at) * 1000),
        image=TRIVY_IMAGE,
    )


def run_trivy_fs(
    target_dir: Path,
    output_json: Path,
    *,
    owner: str,
    repo: str,
    branch: str,
    timeout_sec: int = 300,
) -> None:
    """
    Docker 経由で Trivy FS スキャンを実行し、JSON を output_json に保存する。
    """
    output_json.parent.mkdir(parents=True, exist_ok=True)

    started_at = time.monotonic()
    log_event(
        logging.DEBUG,
        event="trivy_started",
        phase="trivy",
        owner=owner,
        repo=repo,
        branch=branch,
        output_json=str(output_json.resolve()),
        target_dir=str(target_dir.resolve()),
        timeout_sec=timeout_sec,
    )

    def _log_stream(stream_name: str, line: str) -> None:
        log_event(
            logging.DEBUG,
            event="trivy_stream",
            phase="trivy",
            owner=owner,
            repo=repo,
            branch=branch,
            line=line,
            stream=stream_name,
        )

    try:
        cmd = _build_trivy_fs_command(target_dir, output_json)
        stream_command_lines(
            cmd,
            timeout=timeout_sec,
            on_stdout=lambda line: _log_stream("stdout", line),
            on_stderr=lambda line: _log_stream("stderr", line),
            stderr_tail_limit=20,
        )
    except subprocess.CalledProcessError as exc:
        log_event(
            logging.ERROR,
            event="trivy_failed",
            phase="trivy",
            owner=owner,
            repo=repo,
            branch=branch,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            exit_code=exc.returncode,
            output_json=str(output_json.resolve()),
            reason="trivy scan failed",
            stderr_tail=_stderr_tail_from_exception(exc),
            target_dir=str(target_dir.resolve()),
        )
        raise
    except subprocess.TimeoutExpired as exc:
        log_event(
            logging.ERROR,
            event="trivy_failed",
            phase="trivy",
            owner=owner,
            repo=repo,
            branch=branch,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            exit_code=None,
            output_json=str(output_json.resolve()),
            reason="trivy scan timed out",
            stderr_tail=_stderr_tail_from_exception(exc),
            target_dir=str(target_dir.resolve()),
        )
        raise
    except FileNotFoundError as exc:
        runtime_error = TrivyRuntimeError(str(exc))
        log_event(
            logging.ERROR,
            event="trivy_failed",
            phase="trivy",
            owner=owner,
            repo=repo,
            branch=branch,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            exit_code=None,
            output_json=str(output_json.resolve()),
            reason=str(runtime_error),
            stderr_tail=[],
            target_dir=str(target_dir.resolve()),
        )
        raise runtime_error from exc
    except TrivyRuntimeError as exc:
        log_event(
            logging.ERROR,
            event="trivy_failed",
            phase="trivy",
            owner=owner,
            repo=repo,
            branch=branch,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            exit_code=None,
            output_json=str(output_json.resolve()),
            reason=str(exc),
            stderr_tail=[],
            target_dir=str(target_dir.resolve()),
        )
        raise

    log_event(
        logging.DEBUG,
        event="trivy_succeeded",
        phase="trivy",
        owner=owner,
        repo=repo,
        branch=branch,
        duration_ms=int((time.monotonic() - started_at) * 1000),
        output_json=str(output_json.resolve()),
        target_dir=str(target_dir.resolve()),
    )


def _build_trivy_fs_command(target_dir: Path, output_json: Path) -> list[str]:
    # Keep the Trivy runtime policy app-owned. Users do not provide raw config files.
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{target_dir.resolve()}:{TRIVY_WORK_DIR}:ro",
        "-w",
        TRIVY_WORK_DIR,
        "-v",
        f"{output_json.parent.resolve()}:{TRIVY_OUTPUT_DIR}",
        "-v",
        f"{TRIVY_CACHE_VOLUME}:{TRIVY_CACHE_DIR}",
        TRIVY_IMAGE,
        "fs",
        "--skip-db-update",
        "--format",
        "json",
        "--output",
        f"{TRIVY_OUTPUT_DIR}/{output_json.name}",
        "--list-all-pkgs",
        "--scanners",
        "vuln",
        "--no-progress",
    ]
    for skip_dir in TRIVY_DEFAULT_SKIP_DIRS:
        cmd.extend(["--skip-dirs", skip_dir])
    cmd.append(".")
    return cmd


def _stderr_tail_from_exception(exc: subprocess.CalledProcessError | subprocess.TimeoutExpired) -> list[str]:
    stderr = getattr(exc, "stderr", None)
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    if not isinstance(stderr, str) or not stderr:
        return []
    return sanitize_lines(tail_lines(stderr, limit=20))
