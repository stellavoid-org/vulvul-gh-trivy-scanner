import logging
import os
import subprocess
import time
from pathlib import Path

from .logging_utils import log_event, sanitize_lines
from .subprocess_utils import stream_command_lines, tail_lines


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
    Trivy FS スキャンを実行し、JSON を output_json に保存する。
    """
    output_json.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        "trivy",
        "fs",
        "--format",
        "json",
        "--output",
        str(output_json),
        "--list-all-pkgs",
        str(target_dir),
    ]
    env = dict(**os.environ)
    env.setdefault("TRIVY_NON_INTERACTIVE", "true")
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
        stream_command_lines(
            cmd,
            env=env,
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
            stderr_tail=sanitize_lines(tail_lines(exc.stderr or "", limit=20)),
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
