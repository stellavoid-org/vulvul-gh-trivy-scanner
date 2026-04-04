import asyncio
import io
import subprocess
from pathlib import Path
from types import SimpleNamespace
from urllib import error

from vulvul_gh_trivy_scanner.api import GHAccessWithThrottling
from vulvul_gh_trivy_scanner.logging_utils import configure_logging
from vulvul_gh_trivy_scanner.models_repo import GHRepository


def test_get_permissions_success_logs_method(monkeypatch, capsys):
    configure_logging("DEBUG")
    access = GHAccessWithThrottling(1, 1)
    repo = GHRepository(owner="alice", repo="demo")

    async def fake_request(self, repo):
        return True, None

    monkeypatch.setattr(GHAccessWithThrottling, "_request_repo", fake_request, raising=False)

    asyncio.run(access.get_permissions(repo))

    assert repo.is_accessible is True
    assert repo.access_error is None
    captured = capsys.readouterr()
    assert 'event="permission_check_succeeded"' in captured.err
    assert 'method="git"' in captured.err


def test_get_permissions_failure_logs_reason(monkeypatch, capsys):
    configure_logging("DEBUG")
    access = GHAccessWithThrottling(1, 1)
    repo = GHRepository(owner="alice", repo="demo")

    async def fake_request(self, repo):
        return False, "forbidden"

    monkeypatch.setattr(GHAccessWithThrottling, "_request_repo", fake_request, raising=False)

    asyncio.run(access.get_permissions(repo))

    assert repo.is_accessible is False
    assert repo.access_error == "forbidden"
    captured = capsys.readouterr()
    assert 'event="permission_check_failed"' in captured.err
    assert 'reason="forbidden"' in captured.err


def test_clone_sets_workdir(monkeypatch, tmp_path: Path, capsys):
    configure_logging("DEBUG")
    access = GHAccessWithThrottling(1, 1)
    repo = GHRepository(owner="alice", repo="demo")

    calls = []

    def fake_run_checked_capture(cmd, *, env=None, timeout=None):
        calls.append((cmd, env, timeout))
        assert env.get("GIT_TERMINAL_PROMPT") is None
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.api.run_checked_capture", fake_run_checked_capture)

    asyncio.run(access.clone(repo, tmp_path))

    assert repo.work_dir == tmp_path / "alice__demo"
    assert repo.work_dir.exists()
    assert calls, "git clone should be called"
    cmd, env, timeout = calls[0]
    assert cmd[0:2] == ["git", "clone"]
    assert str(repo.work_dir) in cmd
    assert env.get("GIT_TERMINAL_PROMPT") is None
    assert timeout == 300
    captured = capsys.readouterr()
    assert 'event="clone_succeeded"' in captured.err


def test_clone_sets_workdir_with_token(monkeypatch, tmp_path: Path):
    access = GHAccessWithThrottling(1, 1)
    repo = GHRepository(owner="alice", repo="demo", token="token")

    calls = []

    def fake_run_checked_capture(cmd, *, env=None, timeout=None):
        calls.append((cmd, env, timeout))
        assert env.get("GIT_TERMINAL_PROMPT") == "0"
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.api.run_checked_capture", fake_run_checked_capture)

    asyncio.run(access.clone(repo, tmp_path))

    cmd, env, _ = calls[0]
    assert cmd[0:2] == ["git", "clone"]
    assert env.get("GIT_TERMINAL_PROMPT") == "0"


def test_get_permissions_handles_github_errors(monkeypatch, capsys):
    configure_logging("DEBUG")
    access = GHAccessWithThrottling(1, 1)
    repo = GHRepository(owner="alice", repo="demo", token="secret")

    http_error = error.HTTPError(
        "https://api.github.com/repos/alice/demo",
        401,
        "Unauthorized",
        hdrs=None,
        fp=io.BytesIO(b'{"message": "Bad credentials"}'),
    )

    def fake_urlopen(req, timeout):
        raise http_error

    monkeypatch.setattr("vulvul_gh_trivy_scanner.api.request.urlopen", fake_urlopen)

    asyncio.run(access.get_permissions(repo))

    assert repo.is_accessible is False
    assert "GitHub API 401" in (repo.access_error or "")
    assert "Bad credentials" in (repo.access_error or "")
    captured = capsys.readouterr()
    assert 'event="permission_check_failed"' in captured.err
    assert 'method="github_api"' in captured.err


def test_get_permissions_skips_rest_when_no_token(monkeypatch, capsys):
    configure_logging("DEBUG")
    access = GHAccessWithThrottling(1, 1)
    repo = GHRepository(owner="alice", repo="demo", token=None)

    def fake_run_checked_capture(cmd, *, env=None, timeout=None):
        assert "ls-remote" in cmd
        assert env.get("GIT_TERMINAL_PROMPT") is None
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.api.run_checked_capture", fake_run_checked_capture)

    asyncio.run(access.get_permissions(repo))

    assert repo.is_accessible is True
    assert repo.access_error is None
    captured = capsys.readouterr()
    assert 'event="permission_check_succeeded"' in captured.err
    assert 'method="git"' in captured.err


def test_get_permissions_ls_remote_timeout_marks_failed(monkeypatch, capsys):
    configure_logging("DEBUG")
    access = GHAccessWithThrottling(1, 1)
    repo = GHRepository(owner="alice", repo="demo", token=None)

    def fake_run_checked_capture(cmd, *, env=None, timeout=None):
        raise subprocess.TimeoutExpired(cmd="git", timeout=timeout)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.api.run_checked_capture", fake_run_checked_capture)

    asyncio.run(access.get_permissions(repo))

    assert repo.is_accessible is False
    assert repo.access_error == "git ls-remote timed out"
    captured = capsys.readouterr()
    assert 'event="permission_check_failed"' in captured.err
    assert 'reason="git ls-remote timed out"' in captured.err


def test_clone_failure_redacts_token_in_logged_stderr(monkeypatch, tmp_path: Path, capsys):
    configure_logging("DEBUG")
    access = GHAccessWithThrottling(1, 1)
    repo = GHRepository(owner="alice", repo="demo", token="token")

    def fake_run_checked_capture(cmd, *, env=None, timeout=None):
        raise subprocess.CalledProcessError(
            1,
            cmd,
            output="",
            stderr="fatal: https://ghp_secret@github.com/alice/demo.git",
        )

    monkeypatch.setattr("vulvul_gh_trivy_scanner.api.run_checked_capture", fake_run_checked_capture)

    asyncio.run(access.clone(repo, tmp_path))

    assert repo.is_accessible is False
    assert repo.access_error == "clone failed"
    captured = capsys.readouterr()
    assert 'event="clone_failed"' in captured.err
    assert 'stderr_tail=["fatal: https://***@github.com/alice/demo.git"]' in captured.err
    assert "ghp_secret" not in captured.err
