import io
import subprocess
from types import SimpleNamespace

import pytest

from vulvul_gh_trivy_scanner.subprocess_utils import (
    run_checked_capture,
    stream_command_lines,
    tail_lines,
)


def test_run_checked_capture_returns_stdout_stderr_and_returncode(monkeypatch):
    calls = []

    def fake_run(cmd, *, check, capture_output, text, env=None, timeout=None):
        calls.append((cmd, check, capture_output, text, env, timeout))
        return SimpleNamespace(returncode=0, stdout="ok\n", stderr="warn\n")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.subprocess_utils.subprocess.run", fake_run)

    completed = run_checked_capture(["git", "status"], timeout=12)

    assert completed.returncode == 0
    assert completed.stdout == "ok\n"
    assert completed.stderr == "warn\n"
    assert calls == [(["git", "status"], True, True, True, None, 12)]


def test_run_checked_capture_raises_called_process_error_with_captured_streams(monkeypatch):
    def fake_run(cmd, *, check, capture_output, text, env=None, timeout=None):
        raise subprocess.CalledProcessError(2, cmd, output="out\n", stderr="err\n")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.subprocess_utils.subprocess.run", fake_run)

    with pytest.raises(subprocess.CalledProcessError) as excinfo:
        run_checked_capture(["git", "status"])

    assert excinfo.value.returncode == 2
    assert excinfo.value.output == "out\n"
    assert excinfo.value.stderr == "err\n"


def test_stream_command_lines_relays_lines_and_returns_full_streams(monkeypatch):
    class FakeProcess:
        def __init__(self):
            self.stdout = io.StringIO("out1\nout2\n")
            self.stderr = io.StringIO("err1\nerr2\n")
            self.returncode = 0

        def wait(self, timeout=None):
            return self.returncode

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, *, stdout, stderr, text, bufsize, env=None):
        return FakeProcess()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.subprocess_utils.subprocess.Popen", fake_popen)

    stdout_lines = []
    stderr_lines = []
    completed = stream_command_lines(
        ["trivy", "fs"],
        on_stdout=stdout_lines.append,
        on_stderr=stderr_lines.append,
    )

    assert stdout_lines == ["out1", "out2"]
    assert stderr_lines == ["err1", "err2"]
    assert completed.returncode == 0
    assert completed.stdout == "out1\nout2\n"
    assert completed.stderr == "err1\nerr2\n"


def test_stream_command_lines_raises_called_process_error_and_preserves_tail(monkeypatch):
    stderr_text = "".join(f"line-{i}\n" for i in range(25))

    class FakeProcess:
        def __init__(self):
            self.stdout = io.StringIO("")
            self.stderr = io.StringIO(stderr_text)
            self.returncode = 3

        def wait(self, timeout=None):
            return self.returncode

        def kill(self):
            self.returncode = -9

    def fake_popen(cmd, *, stdout, stderr, text, bufsize, env=None):
        return FakeProcess()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.subprocess_utils.subprocess.Popen", fake_popen)

    with pytest.raises(subprocess.CalledProcessError) as excinfo:
        stream_command_lines(["trivy", "fs"], stderr_tail_limit=20)

    assert excinfo.value.returncode == 3
    assert tail_lines(excinfo.value.stderr, limit=20) == [f"line-{i}" for i in range(5, 25)]
