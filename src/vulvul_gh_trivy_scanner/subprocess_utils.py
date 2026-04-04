import subprocess
import threading
from collections import deque
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class CompletedCommand:
    returncode: int
    stdout: str
    stderr: str


def run_checked_capture(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int | None = None,
) -> CompletedCommand:
    completed = subprocess.run(
        cmd,
        check=True,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )
    return CompletedCommand(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def stream_command_lines(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int | None = None,
    on_stdout: Callable[[str], None] | None = None,
    on_stderr: Callable[[str], None] | None = None,
    stderr_tail_limit: int = 20,
) -> CompletedCommand:
    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=env,
    )
    if process.stdout is None or process.stderr is None:
        raise RuntimeError("failed to open subprocess pipes")

    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    stderr_tail = deque(maxlen=stderr_tail_limit)

    def _read_stream(
        stream,
        parts: list[str],
        callback: Callable[[str], None] | None,
        tail: deque[str] | None = None,
    ) -> None:
        for raw_line in stream:
            parts.append(raw_line)
            line = raw_line.rstrip("\n")
            if tail is not None:
                tail.append(line)
            if callback is not None:
                callback(line)

    stdout_thread = threading.Thread(
        target=_read_stream,
        args=(process.stdout, stdout_parts, on_stdout),
        daemon=True,
    )
    stderr_thread = threading.Thread(
        target=_read_stream,
        args=(process.stderr, stderr_parts, on_stderr, stderr_tail),
        daemon=True,
    )
    stdout_thread.start()
    stderr_thread.start()

    try:
        returncode = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        stdout_thread.join()
        stderr_thread.join()
        raise

    stdout_thread.join()
    stderr_thread.join()

    stdout_text = "".join(stdout_parts)
    stderr_text = "".join(stderr_parts)
    if returncode != 0:
        raise subprocess.CalledProcessError(
            returncode,
            cmd,
            output=stdout_text,
            stderr=stderr_text,
        )

    return CompletedCommand(returncode=returncode, stdout=stdout_text, stderr=stderr_text)


def tail_lines(text: str, limit: int = 20) -> list[str]:
    if limit <= 0:
        return []
    lines = [line.rstrip("\n") for line in text.splitlines()]
    return lines[-limit:]
