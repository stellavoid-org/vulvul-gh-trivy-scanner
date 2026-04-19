import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulvul_gh_trivy_scanner import trivy_runner
from vulvul_gh_trivy_scanner.logging_utils import configure_logging


def test_warmup_trivy_vuln_db_builds_command(monkeypatch, capsys):
    configure_logging("DEBUG")
    calls = []

    def fake_run_checked_capture(cmd, *, env=None, timeout=None):
        calls.append((cmd, env, timeout))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(trivy_runner, "run_checked_capture", fake_run_checked_capture)

    trivy_runner.warmup_trivy_vuln_db()

    assert calls, "run_checked_capture should be called"
    cmd, env, timeout = calls[0]
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert "-v" in cmd
    assert "trivy-cache:/root/.cache" in cmd
    assert "aquasec/trivy:0.69.3" in cmd
    assert "image" in cmd
    assert "--download-db-only" in cmd
    assert "--no-progress" in cmd
    assert env is None
    assert timeout == 300

    captured = capsys.readouterr()
    assert 'event="trivy_db_warmup_started"' in captured.err
    assert 'event="trivy_db_warmup_succeeded"' in captured.err


def test_warmup_trivy_vuln_db_logs_failure(monkeypatch, capsys):
    configure_logging("DEBUG")

    def fake_run_checked_capture(cmd, *, env=None, timeout=None):
        raise subprocess.CalledProcessError(
            1,
            cmd,
            output="",
            stderr="line-1\nline-2\n",
        )

    monkeypatch.setattr(trivy_runner, "run_checked_capture", fake_run_checked_capture)

    with pytest.raises(subprocess.CalledProcessError):
        trivy_runner.warmup_trivy_vuln_db()

    captured = capsys.readouterr()
    assert 'event="trivy_db_warmup_failed"' in captured.err
    assert 'stderr_tail=["line-1", "line-2"]' in captured.err


def test_run_trivy_fs_builds_docker_command(monkeypatch, tmp_path: Path, capsys):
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
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert f"{target.resolve()}:/work:ro" in cmd
    assert "-w" in cmd
    assert "/work" in cmd
    assert f"{out.parent.resolve()}:/out" in cmd
    assert "trivy-cache:/root/.cache" in cmd
    assert "aquasec/trivy:0.69.3" in cmd
    assert "fs" in cmd
    assert "--config" not in cmd
    assert all("trivy.yaml" not in part for part in cmd)
    assert "--skip-db-update" in cmd
    assert "--format" in cmd
    assert "json" in cmd
    assert "--output" in cmd
    assert "/out/trivy.json" in cmd
    assert "--list-all-pkgs" in cmd
    assert "--scanners" in cmd
    assert "vuln" in cmd
    assert "--ignore-unfixed" not in cmd
    assert "--no-progress" in cmd
    assert "--skip-dirs" in cmd
    assert "." == cmd[-1]
    assert env is None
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
