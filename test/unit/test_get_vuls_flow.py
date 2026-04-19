import json
import subprocess
from pathlib import Path

from vulvul_gh_trivy_scanner.get_vuls import get_vuls
from vulvul_gh_trivy_scanner.logging_utils import configure_logging
from vulvul_gh_trivy_scanner.models_repo import BranchActivityConfig, GHRepository


MAIN_SHA = "1" * 40
FEATURE_A_SHA = "a" * 40
FEATURE_B_HEAD_SHA = "b" * 40
FEATURE_B_ACTIVE_SHA = "c" * 40
FEATURE_C_SHA = "d" * 40
BASE_SHA = "e" * 40
RELEASE_SHA = "f" * 40


class _StubGHAccess:
    def __init__(self, *_, **__):
        self.perm_calls = 0
        self.clone_calls = 0

    async def get_permissions(self, repo: GHRepository):
        self.perm_calls += 1
        repo.mark_accessible()

    async def clone(self, repo: GHRepository, base_work_dir: Path):
        self.clone_calls += 1
        repo.work_dir = base_work_dir / f"{repo.owner}__{repo.repo}"
        repo.work_dir.mkdir(parents=True, exist_ok=True)


def _write_sample_trivy_json(path: Path):
    sample = {
        "Results": [
            {
                "Target": "poetry.lock",
                "Type": "poetry",
                "Packages": [
                    {
                        "ID": "pkg@1",
                        "Name": "pkg",
                        "Version": "1",
                        "Identifier": {"PURL": "pkg:pypi/pkg@1", "UID": "u"},
                    }
                ],
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-1",
                        "PkgID": "pkg@1",
                        "PkgName": "pkg",
                        "InstalledVersion": "1",
                    }
                ],
            }
        ]
    }
    path.write_text(json.dumps(sample), encoding="utf-8")


def _for_each_ref_output(branch_heads: list[tuple[str, str]], default_branch: str = "main") -> str:
    head_map = dict(branch_heads)
    lines = [
        f"refs/remotes/origin/HEAD\torigin\t{head_map[default_branch]}\trefs/remotes/origin/{default_branch}"
    ]
    for name, sha in branch_heads:
        lines.append(f"refs/remotes/origin/{name}\torigin/{name}\t{sha}\t")
    return "\n".join(lines) + "\n"


def _rev_list_output(rows: list[tuple[int, str, list[str]]]) -> str:
    lines = []
    for ts, sha, parents in rows:
        parent_text = f" {' '.join(parents)}" if parents else ""
        lines.append(f"{ts} {sha}{parent_text}")
    return "\n".join(lines) + "\n"


def _activity_window() -> BranchActivityConfig:
    return BranchActivityConfig(
        since="20251205T180000",
        until="20251205T210000",
    )


def test_get_vuls_flow_without_activity_filter(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    git_calls = []
    check_output_calls = []

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        git_calls.append(cmd)
        return type("R", (), {"stdout": ""})()

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        check_output_calls.append(cmd)
        if "for-each-ref" in cmd:
            return _for_each_ref_output(
                [
                    ("main", MAIN_SHA),
                    ("feature", FEATURE_A_SHA),
                ]
            )
        if "rev-list" in cmd:
            raise AssertionError("rev-list should not be called when branch_activity is not set")
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)

    repos = [
        GHRepository(owner="alice", repo="demo"),
        GHRepository(owner="bob", repo="repo2"),
    ]
    success, failed = get_vuls(
        repos=repos,
        gh_parallelism=2,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=True,
    )

    assert failed == []
    assert len(success) == 2

    for repo in success:
        assert repo.is_accessible is True
        assert repo.out_dir == tmp_path / "repos" / f"{repo.owner}__{repo.repo}"
        assert (repo.out_dir / "main_trivy.json").exists()
        assert (repo.out_dir / "feature_trivy.json").exists()
        assert repo.work_dir is None
        assert [p.branch for p in repo.packages] == ["main", "feature"]
        assert all(p.commit_hash == "abc123" for p in repo.packages)
        assert all(v.commit_hash == "abc123" for v in repo.vulnerabilities)

    assert any("for-each-ref" in cmd for cmd in check_output_calls)
    assert not any("rev-list" in cmd for cmd in check_output_calls)
    assert len([c for c in git_calls if "checkout" in c]) == 4


def test_get_vuls_warms_db_once_before_clone_and_scans(monkeypatch, tmp_path: Path):
    events = []

    class _OrderedStubGHAccess:
        def __init__(self, *_, **__):
            pass

        async def get_permissions(self, repo: GHRepository):
            events.append(("permissions", repo.repo))
            repo.mark_accessible()

        async def clone(self, repo: GHRepository, base_work_dir: Path):
            events.append(("clone", repo.repo))
            repo.work_dir = base_work_dir / f"{repo.owner}__{repo.repo}"
            repo.work_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _OrderedStubGHAccess)

    def fake_warmup(timeout_sec: int = 300):
        events.append(("warmup", timeout_sec))

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        events.append(("scan", branch))
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.warmup_trivy_vuln_db", fake_warmup)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output(
                [
                    ("main", MAIN_SHA),
                    ("feature", FEATURE_A_SHA),
                ]
            )
        if "rev-list" in cmd:
            raise AssertionError("rev-list should not be called when branch_activity is not set")
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)

    success, failed = get_vuls(
        repos=[GHRepository(owner="alice", repo="demo")],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert failed == []
    assert len(success) == 1
    assert events == [
        ("permissions", "demo"),
        ("warmup", 300),
        ("clone", "demo"),
        ("scan", "main"),
        ("scan", "feature"),
    ]


def test_get_vuls_aborts_before_clone_when_db_warmup_fails(monkeypatch, tmp_path: Path):
    clone_calls = []

    class _CloneTrackingStub:
        def __init__(self, *_, **__):
            pass

        async def get_permissions(self, repo: GHRepository):
            repo.mark_accessible()

        async def clone(self, repo: GHRepository, base_work_dir: Path):
            clone_calls.append(repo.repo)
            repo.work_dir = base_work_dir / f"{repo.owner}__{repo.repo}"
            repo.work_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _CloneTrackingStub)

    def fake_warmup(timeout_sec: int = 300):
        raise subprocess.CalledProcessError(1, ["docker", "run"], stderr="db warmup failed")

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        raise AssertionError("repo scans must not start when db warm-up fails")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.warmup_trivy_vuln_db", fake_warmup)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    success, failed = get_vuls(
        repos=[GHRepository(owner="alice", repo="demo")],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert success == []
    assert len(failed) == 1
    assert failed[0].owner == "alice"
    assert failed[0].repo == "demo"
    assert failed[0].is_accessible is False
    assert "warm-up" in (failed[0].access_error or "")
    assert clone_calls == []
    assert list((tmp_path / "work").iterdir()) == []


def test_get_vuls_logs_repo_and_branch_progress(monkeypatch, tmp_path: Path, capsys):
    configure_logging("DEBUG")
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output([("main", MAIN_SHA), ("feature", FEATURE_A_SHA)])
        if "rev-list" in cmd:
            raise AssertionError("rev-list should not be called when branch_activity is not set")
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    success, failed = get_vuls(
        repos=[GHRepository(owner="alice", repo="demo")],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=True,
    )

    assert failed == []
    assert len(success) == 1

    captured = capsys.readouterr()
    assert 'event="branch_selection_summary"' in captured.err
    assert 'event="repo_scan_started"' in captured.err
    assert 'event="branch_scan_started"' in captured.err
    assert 'event="commit_resolved"' in captured.err
    assert 'event="trivy_json_parsed"' in captured.err
    assert 'event="branch_scan_succeeded"' in captured.err
    assert 'event="repo_scan_succeeded"' in captured.err
    assert 'event="work_dir_cleared"' in captured.err


def test_branch_regex_filters_without_activity_filter(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output(
                [
                    ("main", MAIN_SHA),
                    ("feature/X", FEATURE_A_SHA),
                    ("hotfix/1", FEATURE_C_SHA),
                ]
            )
        if "rev-list" in cmd:
            raise AssertionError("rev-list should not be called when branch_activity is not set")
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    repo = GHRepository(
        owner="alice",
        repo="demo",
        all_branches=False,
        branch_regexes=["feature/.*"],
        scan_default_branch=True,
    )

    success, failed = get_vuls(
        repos=[repo],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert failed == []
    assert len(success) == 1
    scanned_branches = [p.branch for p in success[0].packages]
    assert scanned_branches == ["main", "feature/X"]
    assert scanned_branches.count("main") == 1
    assert (success[0].out_dir / "feature__X_trivy.json").exists()
    assert not (success[0].out_dir / "feature/X_trivy.json").exists()


def test_zero_selected_branches_logs_summary_and_succeeds(monkeypatch, tmp_path: Path, capsys):
    configure_logging("DEBUG")
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        raise AssertionError("trivy should not run when no branches are selected")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output([("main", MAIN_SHA), ("feature/X", FEATURE_A_SHA)])
        if "rev-list" in cmd:
            raise AssertionError("rev-list should not be called when branch_activity is not set")
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        raise AssertionError("checkout should not run when no branches are selected")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    repo = GHRepository(
        owner="alice",
        repo="demo",
        all_branches=False,
        branch_regexes=["release/.*"],
        scan_default_branch=False,
    )

    success, failed = get_vuls(
        repos=[repo],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert failed == []
    assert len(success) == 1
    assert success[0].packages == []
    assert success[0].vulnerabilities == []

    captured = capsys.readouterr()
    assert 'event="branch_selection_summary"' in captured.err
    assert 'selected_branch_count=0' in captured.err
    assert 'event="repo_scan_started"' in captured.err
    assert 'event="repo_scan_succeeded"' in captured.err
    assert 'package_count=0' in captured.err
    assert 'vulnerability_count=0' in captured.err


def test_branch_activity_filters_with_history_reachability(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output(
                [
                    ("main", MAIN_SHA),
                    ("feature/A", FEATURE_A_SHA),
                    ("feature/B", FEATURE_B_HEAD_SHA),
                    ("feature/C", FEATURE_C_SHA),
                ]
            )
        if "rev-list" in cmd:
            return _rev_list_output(
                [
                    (1764941400, FEATURE_C_SHA, [MAIN_SHA]),
                    (1764939889, FEATURE_B_HEAD_SHA, [FEATURE_B_ACTIVE_SHA]),
                    (1764936000, FEATURE_B_ACTIVE_SHA, [MAIN_SHA]),
                    (1764927000, FEATURE_A_SHA, [MAIN_SHA]),
                    (1764919943, MAIN_SHA, [BASE_SHA]),
                    (1764916000, BASE_SHA, []),
                ]
            )
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    repo = GHRepository(
        owner="alice",
        repo="demo",
        all_branches=False,
        branch_regexes=["feature/.*"],
        scan_default_branch=False,
        branch_activity=_activity_window(),
    )

    success, failed = get_vuls(
        repos=[repo],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert failed == []
    assert len(success) == 1
    assert [p.branch for p in success[0].packages] == ["feature/A", "feature/B"]


def test_scan_default_branch_bypasses_name_and_activity_filters(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output(
                [
                    ("main", MAIN_SHA),
                    ("feature/A", FEATURE_A_SHA),
                    ("release/1", RELEASE_SHA),
                ]
            )
        if "rev-list" in cmd:
            return _rev_list_output(
                [
                    (1764941400, RELEASE_SHA, [MAIN_SHA]),
                    (1764927000, FEATURE_A_SHA, [MAIN_SHA]),
                    (1764919943, MAIN_SHA, [BASE_SHA]),
                    (1764916000, BASE_SHA, []),
                ]
            )
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    repo = GHRepository(
        owner="alice",
        repo="demo",
        all_branches=False,
        branch_regexes=["release/.*"],
        scan_default_branch=True,
        branch_activity=_activity_window(),
    )

    success, failed = get_vuls(
        repos=[repo],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert failed == []
    assert len(success) == 1
    assert [p.branch for p in success[0].packages] == ["main"]


def test_scan_default_branch_does_not_duplicate_default_when_normally_selected(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output(
                [
                    ("feature/A", FEATURE_A_SHA),
                    ("main", MAIN_SHA),
                ]
            )
        if "rev-list" in cmd:
            return _rev_list_output(
                [
                    (1764927000, FEATURE_A_SHA, [MAIN_SHA]),
                    (1764919943, MAIN_SHA, [BASE_SHA]),
                    (1764916000, BASE_SHA, []),
                ]
            )
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    repo = GHRepository(
        owner="alice",
        repo="demo",
        all_branches=False,
        branch_regexes=["feature/.*", "main"],
        scan_default_branch=True,
        branch_activity=_activity_window(),
    )

    success, failed = get_vuls(
        repos=[repo],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert failed == []
    assert len(success) == 1
    assert [p.branch for p in success[0].packages] == ["feature/A", "main"]


def test_branch_activity_with_all_branches_preserves_remote_order(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output(
                [
                    ("feature/B", FEATURE_B_HEAD_SHA),
                    ("main", MAIN_SHA),
                    ("feature/A", FEATURE_A_SHA),
                    ("feature/C", FEATURE_C_SHA),
                ]
            )
        if "rev-list" in cmd:
            return _rev_list_output(
                [
                    (1764941400, FEATURE_C_SHA, [MAIN_SHA]),
                    (1764939889, FEATURE_B_HEAD_SHA, [FEATURE_B_ACTIVE_SHA]),
                    (1764936000, FEATURE_B_ACTIVE_SHA, [MAIN_SHA]),
                    (1764927000, FEATURE_A_SHA, [MAIN_SHA]),
                    (1764919943, MAIN_SHA, [BASE_SHA]),
                    (1764916000, BASE_SHA, []),
                ]
            )
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    repo = GHRepository(
        owner="alice",
        repo="demo",
        all_branches=True,
        scan_default_branch=False,
        branch_activity=_activity_window(),
    )

    success, failed = get_vuls(
        repos=[repo],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert failed == []
    assert len(success) == 1
    assert [p.branch for p in success[0].packages] == ["feature/B", "feature/A"]


def test_branch_activity_since_only_is_open_ended(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output(
                [
                    ("feature/A", FEATURE_A_SHA),
                    ("feature/C", FEATURE_C_SHA),
                ],
                default_branch="feature/A",
            )
        if "rev-list" in cmd:
            return _rev_list_output(
                [
                    (1764941400, FEATURE_C_SHA, [BASE_SHA]),
                    (1764927000, FEATURE_A_SHA, [BASE_SHA]),
                    (1764916000, BASE_SHA, []),
                ]
            )
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    repo = GHRepository(
        owner="alice",
        repo="demo",
        all_branches=True,
        scan_default_branch=False,
        branch_activity=BranchActivityConfig(since="20251205T180000"),
    )

    success, failed = get_vuls(
        repos=[repo],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert failed == []
    assert len(success) == 1
    assert [p.branch for p in success[0].packages] == ["feature/A", "feature/C"]


def test_branch_activity_until_only_is_open_ended(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        _write_sample_trivy_json(output_json)

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            return _for_each_ref_output(
                [
                    ("feature/A", FEATURE_A_SHA),
                    ("feature/C", FEATURE_C_SHA),
                ],
                default_branch="feature/A",
            )
        if "rev-list" in cmd:
            return _rev_list_output(
                [
                    (1764927000, FEATURE_A_SHA, [BASE_SHA]),
                    (1764941400, FEATURE_C_SHA, []),
                    (1764916000, BASE_SHA, []),
                ]
            )
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    repo = GHRepository(
        owner="alice",
        repo="demo",
        all_branches=True,
        scan_default_branch=False,
        branch_activity=BranchActivityConfig(until="20251205T210000"),
    )

    success, failed = get_vuls(
        repos=[repo],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert failed == []
    assert len(success) == 1
    assert [p.branch for p in success[0].packages] == ["feature/A"]


def test_clone_failure_is_marked_failed(monkeypatch, tmp_path: Path):
    class _CloneFailureStub:
        def __init__(self, *_, **__):
            pass

        async def get_permissions(self, repo: GHRepository):
            repo.mark_accessible()

        async def clone(self, repo: GHRepository, base_work_dir: Path):
            repo.mark_inaccessible("clone failed")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _CloneFailureStub)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        raise AssertionError("trivy should not be called when clone failed")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    repos = [GHRepository(owner="alice", repo="demo")]
    success, failed = get_vuls(
        repos=repos,
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert success == []
    assert len(failed) == 1
    assert failed[0].access_error == "clone failed"


def test_branch_metadata_failure_does_not_fallback_to_main(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.GHAccessWithThrottling", _StubGHAccess)

    def fake_run_trivy_fs(target_dir: Path, output_json: Path, *, owner: str, repo: str, branch: str, timeout_sec: int = 300):
        raise AssertionError("trivy should not be called when branch metadata cannot be loaded")

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.run_trivy_fs", fake_run_trivy_fs)

    def fake_check_output(cmd, text=False, env=None, timeout=None):
        if "for-each-ref" in cmd:
            raise subprocess.CalledProcessError(returncode=1, cmd=cmd)
        if "rev-parse" in cmd:
            return "abc123\n"
        return ""

    def fake_run(cmd, check, capture_output=False, text=False, env=None, timeout=None):
        return type("R", (), {"stdout": ""})()

    import subprocess

    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.check_output", fake_check_output)
    monkeypatch.setattr("vulvul_gh_trivy_scanner.get_vuls.subprocess.run", fake_run)

    repo = GHRepository(
        owner="alice",
        repo="demo",
        all_branches=False,
        branch_regexes=["release/.*"],
        scan_default_branch=False,
    )

    success, failed = get_vuls(
        repos=[repo],
        gh_parallelism=1,
        trivy_parallelism=1,
        out_root=tmp_path,
        clear_work_dir=False,
    )

    assert success == []
    assert len(failed) == 1
    assert failed[0].access_error == "no branches to scan"
