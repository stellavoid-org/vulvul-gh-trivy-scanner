import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Tuple

from .api import GHAccessWithThrottling
from .models_repo import BranchActivityConfig, GHRepository
from .models_vuln import Package, Vul
from .trivy_runner import run_trivy_fs


@dataclass(frozen=True)
class _RemoteBranchRef:
    name: str
    head_sha: str


@dataclass(frozen=True)
class _BranchActivityWindow:
    since_ts: int | None
    until_ts: int | None


@dataclass(frozen=True)
class _CommitGraph:
    parents_by_sha: dict[str, list[str]]
    commit_ts_by_sha: dict[str, int]


async def _process_permissions(
    repos: List[GHRepository],
    gh_access: GHAccessWithThrottling,
) -> None:
    await asyncio.gather(*(gh_access.get_permissions(r) for r in repos))


async def _process_clone(
    repos: List[GHRepository],
    gh_access: GHAccessWithThrottling,
    base_work_dir: Path,
) -> None:
    await asyncio.gather(*(gh_access.clone(r, base_work_dir) for r in repos if r.is_accessible))


def parse_trivy_json(
    json_path: Path,
    branch: str | None = None,
    commit_hash: str | None = None,
) -> tuple[list[Vul], list[Package]]:
    data = json.loads(json_path.read_text(encoding="utf-8"))

    all_vuls: list[Vul] = []
    all_packages: list[Package] = []

    for result in data.get("Results", []):
        target = result.get("Target")
        manager = result.get("Type")

        pkg_map: Dict[str, Package] = {}
        for entry in result.get("Packages", []) or []:
            pkg = _parse_package_entry(entry, target, manager, branch, commit_hash)
            all_packages.append(pkg)
            if pkg.id:
                pkg_map[pkg.id] = pkg

        for entry in result.get("Vulnerabilities", []) or []:
            vul = _parse_vuln_entry(entry, target, pkg_map, branch, commit_hash)
            all_vuls.append(vul)

    return all_vuls, all_packages


def _parse_package_entry(
    entry: dict,
    target: str | None,
    manager: str | None,
    branch: str | None,
    commit_hash: str | None,
) -> Package:
    identifier = entry.get("Identifier") or {}
    purl = identifier.get("PURL")
    uid = identifier.get("UID")

    ecosystem = None
    if purl and purl.startswith("pkg:"):
        try:
            ecosystem = purl.split(":", 1)[1].split("/", 1)[0]
        except Exception:
            ecosystem = None

    return Package(
        id=entry.get("ID"),
        name=entry.get("Name") or "",
        version=entry.get("Version") or "",
        purl=purl,
        uid=uid,
        ecosystem=ecosystem,
        manager=manager,
        path=target,
        branch=branch,
        commit_hash=commit_hash,
        depends_on_ids=entry.get("DependsOn", []) or [],
    )


def _parse_vuln_entry(
    entry: dict,
    target: str | None,
    pkg_map: Dict[str, Package],
    branch: str | None,
    commit_hash: str | None,
) -> Vul:
    vuln_id = entry.get("VulnerabilityID", "")
    pkg_id = entry.get("PkgID")
    pkg_name = entry.get("PkgName")
    installed_version = entry.get("InstalledVersion")

    fixed_version = entry.get("FixedVersion")
    if not isinstance(fixed_version, str):
        fixed_version = None

    cvss_field = entry.get("CVSS") or {}
    cvss: Dict[str, Dict[str, float | str | None]] = {}
    for source, cv in cvss_field.items():
        cvss[source] = {
            "v3_score": cv.get("V3Score"),
            "v3_vector": cv.get("V3Vector"),
        }

    vul = Vul(
        file_path=target or "",
        vulnerability_id=vuln_id,
        title=entry.get("Title"),
        description=entry.get("Description"),
        severity=entry.get("Severity"),
        status=entry.get("Status"),
        severity_source=entry.get("SeveritySource"),
        primary_url=entry.get("PrimaryURL"),
        cwe_ids=entry.get("CweIDs", []) or [],
        references=entry.get("References", []) or [],
        cvss=cvss,
        published_date=entry.get("PublishedDate"),
        last_modified_date=entry.get("LastModifiedDate"),
        pkg_id=pkg_id,
        pkg_name=pkg_name,
        installed_version=installed_version,
        fixed_version=fixed_version,
        branch=branch,
        commit_hash=commit_hash,
        raw=entry,
    )

    if pkg_id and pkg_id in pkg_map:
        vul.package = pkg_map[pkg_id]

    return vul


def get_vuls(
    repos: List[GHRepository],
    gh_parallelism: int,
    trivy_parallelism: int,
    out_root: Path,
    clear_work_dir: bool = False,
) -> Tuple[List[GHRepository], List[GHRepository]]:
    gh_access = GHAccessWithThrottling(
        max_parallelism_clone=gh_parallelism,
        max_parallelism_get_permissions=gh_parallelism,
    )

    base_work_dir = out_root / "work"
    base_work_dir.mkdir(parents=True, exist_ok=True)

    asyncio.run(_process_permissions(repos, gh_access))

    accessible = [r for r in repos if r.is_accessible]
    failed: List[GHRepository] = [r for r in repos if not r.is_accessible]

    asyncio.run(_process_clone(accessible, gh_access, base_work_dir))

    cloned_accessible = [r for r in accessible if r.is_accessible and r.work_dir]
    failed.extend([r for r in accessible if not r.is_accessible or not r.work_dir])

    reference_now = datetime.now().astimezone()
    results: list[GHRepository] = []
    with ThreadPoolExecutor(max_workers=trivy_parallelism or 1) as executor:
        future_map = {
            executor.submit(_scan_repo_sync, repo, out_root, clear_work_dir, reference_now): repo
            for repo in cloned_accessible
        }
        for future in as_completed(future_map):
            repo = future.result()
            results.append(repo)

    for repo in results:
        if repo.is_accessible:
            continue
        failed.append(repo)

    success = [r for r in results if r.is_accessible]
    return success, failed


def _scan_repo_sync(
    repo: GHRepository,
    out_root: Path,
    clear_work_dir: bool,
    reference_now: datetime,
) -> GHRepository:
    if not repo.work_dir:
        repo.mark_inaccessible("clone failed")
        return repo

    print(f"INFO: start scanning {repo.owner}/{repo.repo}", file=sys.stderr)

    if not repo.branches:
        repo.branches = _select_remote_branches(repo, reference_now)
        if not repo.branches:
            repo.mark_inaccessible("no branches to scan")
            return repo

    repo.out_dir = out_root / "repos" / f"{repo.owner}__{repo.repo}"
    repo.out_dir.mkdir(parents=True, exist_ok=True)

    repo.vulnerabilities = []
    repo.packages = []

    _scan_branches_sync(repo, repo.branches)

    if clear_work_dir and repo.work_dir:
        shutil.rmtree(repo.work_dir, ignore_errors=True)
        repo.work_dir = None

    print(f"INFO: finished scanning {repo.owner}/{repo.repo}", file=sys.stderr)

    return repo


def _select_remote_branches(repo: GHRepository, reference_now: datetime) -> list[str]:
    if not repo.work_dir:
        return []

    branch_refs, default_branch = _load_remote_branch_metadata(repo.work_dir)
    if not branch_refs:
        return []

    regexes = [re.compile(pattern) for pattern in (repo.branch_regexes or [])]
    activity_window = _resolve_branch_activity_window(repo.branch_activity, reference_now)
    commit_graph = _load_remote_commit_graph(repo.work_dir) if activity_window else None
    active_commits = (
        {
            sha
            for sha, commit_ts in commit_graph.commit_ts_by_sha.items()
            if _is_commit_in_window(commit_ts, activity_window)
        }
        if commit_graph and activity_window
        else set()
    )
    activity_memo: dict[str, bool] = {}

    selected: list[str] = []
    for ref in branch_refs:
        if default_branch and ref.name == default_branch and repo.scan_default_branch:
            include = True
        else:
            include = _branch_name_matches(ref.name, repo.all_branches, regexes)
            if include and commit_graph and activity_window:
                include = _branch_activity_matches(
                    ref.head_sha,
                    commit_graph.parents_by_sha,
                    active_commits,
                    activity_memo,
                )
        if include and ref.name not in selected:
            selected.append(ref.name)

    if repo.scan_default_branch and default_branch and default_branch not in selected:
        selected.append(default_branch)

    return selected


def _load_remote_branch_metadata(work_dir: Path) -> tuple[list[_RemoteBranchRef], str | None]:
    try:
        output = subprocess.check_output(
            [
                "git",
                "-C",
                str(work_dir),
                "for-each-ref",
                "--format=%(refname)\t%(refname:short)\t%(objectname)\t%(symref)",
                "refs/remotes/origin",
            ],
            text=True,
            env=_git_env(),
            timeout=60,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return [], None

    default_branch = None
    branch_refs: list[_RemoteBranchRef] = []
    seen: set[str] = set()
    prefix = "refs/remotes/origin/"

    for line in output.splitlines():
        if not line.strip():
            continue
        refname, _, head_sha, symref = (line.split("\t") + ["", "", "", ""])[:4]
        if refname == "refs/remotes/origin/HEAD":
            if symref.startswith(prefix):
                default_branch = symref[len(prefix):]
            continue
        if not refname.startswith(prefix):
            continue
        name = refname[len(prefix):]
        if not name or name in seen:
            continue
        branch_refs.append(_RemoteBranchRef(name=name, head_sha=head_sha))
        seen.add(name)

    return branch_refs, default_branch


def _resolve_branch_activity_window(
    branch_activity: BranchActivityConfig | None,
    reference_now: datetime,
) -> _BranchActivityWindow | None:
    if branch_activity is None:
        return None

    if branch_activity.past_days is not None:
        return _BranchActivityWindow(
            since_ts=int((reference_now - timedelta(days=branch_activity.past_days)).timestamp()),
            until_ts=int(reference_now.timestamp()),
        )

    return _BranchActivityWindow(
        since_ts=_parse_branch_activity_timestamp(branch_activity.since, reference_now),
        until_ts=_parse_branch_activity_timestamp(branch_activity.until, reference_now),
    )


def _parse_branch_activity_timestamp(value: str | None, reference_now: datetime) -> int | None:
    if value is None:
        return None
    dt = datetime.strptime(value, "%Y%m%dT%H%M%S")
    return int(dt.replace(tzinfo=reference_now.tzinfo).timestamp())


def _load_remote_commit_graph(work_dir: Path) -> _CommitGraph:
    try:
        output = subprocess.check_output(
            [
                "git",
                "-C",
                str(work_dir),
                "rev-list",
                "--timestamp",
                "--parents",
                "--remotes=origin",
            ],
            text=True,
            env=_git_env(),
            timeout=120,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return _CommitGraph(parents_by_sha={}, commit_ts_by_sha={})

    parents_by_sha: dict[str, list[str]] = {}
    commit_ts_by_sha: dict[str, int] = {}
    for line in output.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            commit_ts = int(parts[0])
        except ValueError:
            continue
        sha = parts[1]
        parents_by_sha[sha] = parts[2:]
        commit_ts_by_sha[sha] = commit_ts

    return _CommitGraph(parents_by_sha=parents_by_sha, commit_ts_by_sha=commit_ts_by_sha)


def _branch_name_matches(
    branch_name: str,
    all_branches: bool,
    regexes: list[re.Pattern[str]],
) -> bool:
    if all_branches:
        return True
    return any(regex.search(branch_name) for regex in regexes)


def _is_commit_in_window(commit_ts: int, window: _BranchActivityWindow) -> bool:
    if window.since_ts is not None and commit_ts < window.since_ts:
        return False
    if window.until_ts is not None and commit_ts > window.until_ts:
        return False
    return True


def _branch_activity_matches(
    head_sha: str,
    parents_by_sha: dict[str, list[str]],
    active_commits: set[str],
    memo: dict[str, bool],
) -> bool:
    if head_sha in memo:
        return memo[head_sha]

    stack: list[tuple[str, bool]] = [(head_sha, False)]
    while stack:
        sha, expanded = stack.pop()
        if sha in memo:
            continue
        if sha in active_commits:
            memo[sha] = True
            continue

        parents = parents_by_sha.get(sha, [])
        if expanded:
            memo[sha] = any(memo.get(parent, False) for parent in parents)
            continue

        stack.append((sha, True))
        for parent in parents:
            if parent not in memo:
                stack.append((parent, False))

    return memo.get(head_sha, False)


def _scan_branches_sync(repo: GHRepository, branches: List[str]) -> None:
    for branch in branches:
        try:
            vuls, pkgs = _process_branch_sync(repo, branch)
            repo.vulnerabilities.extend(vuls)
            repo.packages.extend(pkgs)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            repo.mark_inaccessible(f"branch checkout failed: {branch}: {exc}")
            break


def _process_branch_sync(repo: GHRepository, branch: str) -> tuple[list[Vul], list[Package]]:
    _checkout_branch(repo.work_dir, branch)
    commit_hash = _get_commit_hash(repo.work_dir)

    trivy_json = repo.out_dir / f"{_branch_artifact_name(branch)}_trivy.json"
    run_trivy_fs(repo.work_dir, trivy_json)

    return parse_trivy_json(trivy_json, branch=branch, commit_hash=commit_hash)


def _checkout_branch(work_dir: Path, branch: str) -> None:
    subprocess.run(
        ["git", "-C", str(work_dir), "checkout", branch],
        check=True,
        env=_git_env(),
        timeout=120,
    )


def _get_commit_hash(work_dir: Path) -> str:
    return (
        subprocess.check_output(
            ["git", "-C", str(work_dir), "rev-parse", "HEAD"],
            text=True,
            env=_git_env(),
            timeout=30,
        ).strip()
    )


def _branch_artifact_name(branch: str) -> str:
    return branch.replace("/", "__")


def _git_env() -> dict[str, str]:
    env = dict(**os.environ)
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    return env
