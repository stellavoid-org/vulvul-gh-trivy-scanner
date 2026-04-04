import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulvul_gh_trivy_scanner import trivy_runner
from vulvul_gh_trivy_scanner.logging_utils import configure_logging


def test_run_trivy_fs_builds_command(monkeypatch, tmp_path: Path, capsys):
    configure_logging("DEBUG")
    calls = []

    def fake_stream_command_lines(
        cmd,
        *,
        env=None,
        timeout=None,
        on_stdout=None,
        on_stderr=None,
        stderr_tail_limit=20,
    ):
        calls.append((cmd, env, timeout, stderr_tail_limit))
        on_stderr("INFO Number of language-specific files num=3")
        return SimpleNamespace(returncode=0, stdout="", stderr="INFO Number of language-specific files num=3\n")

    monkeypatch.setattr(trivy_runner, "stream_command_lines", fake_stream_command_lines)

    target = tmp_path / "repo"
    target.mkdir()
    out = tmp_path / "out" / "trivy.json"

    trivy_runner.run_trivy_fs(
        target,
        out,
        owner="alice",
        repo="demo",
        branch="main",
    )

    assert out.parent.exists()
    assert calls, "stream_command_lines should be called"
    cmd, env, timeout, stderr_tail_limit = calls[0]
    assert cmd[:3] == ["trivy", "fs", "--format"]
    assert "--list-all-pkgs" in cmd
    assert str(target) in cmd
    assert env.get("TRIVY_NON_INTERACTIVE") == "true"
    assert timeout == 300
    assert stderr_tail_limit == 20

    captured = capsys.readouterr()
    assert 'event="trivy_started"' in captured.err
    assert 'event="trivy_stream"' in captured.err
    assert 'event="trivy_succeeded"' in captured.err


def test_run_trivy_fs_hides_raw_lines_at_info(monkeypatch, tmp_path: Path, capsys):
    configure_logging("INFO")

    def fake_stream_command_lines(
        cmd,
        *,
        env=None,
        timeout=None,
        on_stdout=None,
        on_stderr=None,
        stderr_tail_limit=20,
    ):
        on_stderr("INFO Number of language-specific files num=3")
        return SimpleNamespace(returncode=0, stdout="", stderr="INFO Number of language-specific files num=3\n")

    monkeypatch.setattr(trivy_runner, "stream_command_lines", fake_stream_command_lines)

    target = tmp_path / "repo"
    target.mkdir()

    trivy_runner.run_trivy_fs(
        target,
        tmp_path / "out.json",
        owner="alice",
        repo="demo",
        branch="main",
    )

    captured = capsys.readouterr()
    assert 'event="trivy_stream"' not in captured.err


def test_run_trivy_fs_raises_on_failure(monkeypatch, tmp_path: Path, capsys):
    configure_logging("DEBUG")

    def fake_stream_command_lines(
        cmd,
        *,
        env=None,
        timeout=None,
        on_stdout=None,
        on_stderr=None,
        stderr_tail_limit=20,
    ):
        raise subprocess.CalledProcessError(
            1,
            cmd,
            output="",
            stderr="line-1\nline-2\n",
        )

    monkeypatch.setattr(trivy_runner, "stream_command_lines", fake_stream_command_lines)

    with pytest.raises(trivy_runner.subprocess.CalledProcessError):
        trivy_runner.run_trivy_fs(
            tmp_path,
            tmp_path / "out.json",
            owner="alice",
            repo="demo",
            branch="main",
        )

    captured = capsys.readouterr()
    assert 'event="trivy_failed"' in captured.err
    assert 'stderr_tail=["line-1", "line-2"]' in captured.err
