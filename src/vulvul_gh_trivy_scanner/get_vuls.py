import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Tuple

from .api import GHAccessWithThrottling
from .logging_utils import log_event, sanitize_lines
from .models_repo import BranchActivityConfig, GHRepository
from .models_vuln import Package, Vul
from .subprocess_utils import tail_lines
from .trivy_runner import TrivyRuntimeError, run_trivy_fs, warmup_trivy_vuln_db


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


@dataclass(frozen=True)
class _BranchSelectionResult:
    selected_branches: list[str]
    default_branch: str | None
    remote_branch_count: int
    skipped_name_count: int
    skipped_activity_count: int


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

    if accessible:
        try:
            warmup_trivy_vuln_db()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, TrivyRuntimeError):
            for repo in accessible:
                repo.mark_inaccessible("trivy db warm-up failed")
            failed.extend(accessible)
            return [], failed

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
    started_at = time.monotonic()
    if not repo.work_dir:
        repo.mark_inaccessible("clone failed")
        return repo

    if not repo.branches:
        selection = _select_remote_branches(repo, reference_now)
        if selection is None:
            repo.mark_inaccessible("no branches to scan")
            log_event(
                logging.ERROR,
                event="repo_scan_failed",
                phase="repo_scan",
                owner=repo.owner,
                repo=repo.repo,
                duration_ms=int((time.monotonic() - started_at) * 1000),
                failed_branch="-",
                reason=repo.access_error,
            )
            return repo
        repo.branches = selection.selected_branches
        _log_branch_selection(repo, selection)

    repo.out_dir = out_root / "repos" / f"{repo.owner}__{repo.repo}"
    repo.out_dir.mkdir(parents=True, exist_ok=True)

    repo.vulnerabilities = []
    repo.packages = []

    log_event(
        logging.INFO,
        event="repo_scan_started",
        phase="repo_scan",
        owner=repo.owner,
        repo=repo.repo,
        selected_branch_count=len(repo.branches),
    )
    _scan_branches_sync(repo, repo.branches)

    if clear_work_dir and repo.work_dir:
        shutil.rmtree(repo.work_dir, ignore_errors=True)
        log_event(
            logging.INFO,
            event="work_dir_cleared",
            phase="cleanup",
            owner=repo.owner,
            repo=repo.repo,
            path=str(repo.work_dir.resolve()),
        )
        repo.work_dir = None

    if repo.is_accessible:
        log_event(
            logging.INFO,
            event="repo_scan_succeeded",
            phase="repo_scan",
            owner=repo.owner,
            repo=repo.repo,
            branch_count=len(repo.branches),
            duration_ms=int((time.monotonic() - started_at) * 1000),
            package_count=len(repo.packages),
            vulnerability_count=len(repo.vulnerabilities),
        )
    else:
        log_event(
            logging.ERROR,
            event="repo_scan_failed",
            phase="repo_scan",
            owner=repo.owner,
            repo=repo.repo,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            failed_branch=(repo.branches[-1] if repo.branches else "-"),
            reason=repo.access_error or "unknown error",
        )

    return repo


def _select_remote_branches(repo: GHRepository, reference_now: datetime) -> _BranchSelectionResult | None:
    if not repo.work_dir:
        return None

    metadata = _load_remote_branch_metadata(repo.work_dir)
    if metadata is None:
        return None
    branch_refs, default_branch = metadata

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
    skipped_name_count = 0
    skipped_activity_count = 0
    for ref in branch_refs:
        forced_default = bool(default_branch and ref.name == default_branch and repo.scan_default_branch)
        name_match = _branch_name_matches(ref.name, repo.all_branches, regexes)
        activity_match = True
        if commit_graph and activity_window:
            activity_match = _branch_activity_matches(
                ref.head_sha,
                commit_graph.parents_by_sha,
                active_commits,
                activity_memo,
            )

        include = forced_default or (name_match and activity_match)
        if include and ref.name not in selected:
            selected.append(ref.name)
            log_event(
                logging.DEBUG,
                event="branch_selected",
                phase="branch_selection",
                owner=repo.owner,
                repo=repo.repo,
                branch=ref.name,
                reason="default_branch_forced" if forced_default else ("activity_match" if activity_window else "name_match"),
            )
        elif not include:
            if not name_match:
                skipped_name_count += 1
                reason = "name_mismatch"
            else:
                skipped_activity_count += 1
                reason = "activity_mismatch"
            log_event(
                logging.DEBUG,
                event="branch_skipped",
                phase="branch_selection",
                owner=repo.owner,
                repo=repo.repo,
                branch=ref.name,
                reason=reason,
            )

    if repo.scan_default_branch and default_branch and default_branch not in selected:
        selected.append(default_branch)
        log_event(
            logging.DEBUG,
            event="branch_selected",
            phase="branch_selection",
            owner=repo.owner,
            repo=repo.repo,
            branch=default_branch,
            reason="default_branch_forced",
        )

    return _BranchSelectionResult(
        selected_branches=selected,
        default_branch=default_branch,
        remote_branch_count=len(branch_refs),
        skipped_name_count=skipped_name_count,
        skipped_activity_count=skipped_activity_count,
    )


def _load_remote_branch_metadata(work_dir: Path) -> tuple[list[_RemoteBranchRef], str | None] | None:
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
        return None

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
    branch_total = len(branches)
    for index, branch in enumerate(branches, start=1):
        branch_started_at = time.monotonic()
        log_event(
            logging.INFO,
            event="branch_scan_started",
            phase="branch_scan",
            owner=repo.owner,
            repo=repo.repo,
            branch=branch,
            branch_index=index,
            branch_total=branch_total,
        )
        try:
            vuls, pkgs = _process_branch_sync(repo, branch)
            repo.vulnerabilities.extend(vuls)
            repo.packages.extend(pkgs)
            commit_hash = pkgs[0].commit_hash if pkgs else (vuls[0].commit_hash if vuls else _get_commit_hash(repo.work_dir))
            log_event(
                logging.INFO,
                event="branch_scan_succeeded",
                phase="branch_scan",
                owner=repo.owner,
                repo=repo.repo,
                branch=branch,
                commit_hash=commit_hash or "",
                duration_ms=int((time.monotonic() - branch_started_at) * 1000),
                package_count=len(pkgs),
                vulnerability_count=len(vuls),
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, TrivyRuntimeError) as exc:
            repo.mark_inaccessible(f"branch scan failed: {branch}: {exc}")
            log_event(
                logging.ERROR,
                event="branch_scan_failed",
                phase="branch_scan",
                owner=repo.owner,
                repo=repo.repo,
                branch=branch,
                duration_ms=int((time.monotonic() - branch_started_at) * 1000),
                reason=str(exc),
            )
            break


def _process_branch_sync(repo: GHRepository, branch: str) -> tuple[list[Vul], list[Package]]:
    _checkout_branch(repo, branch)
    commit_hash = _get_commit_hash(repo.work_dir)
    log_event(
        logging.DEBUG,
        event="commit_resolved",
        phase="branch_scan",
        owner=repo.owner,
        repo=repo.repo,
        branch=branch,
        commit_hash=commit_hash,
    )

    trivy_json = repo.out_dir / f"{_branch_artifact_name(branch)}_trivy.json"
    run_trivy_fs(
        repo.work_dir,
        trivy_json,
        owner=repo.owner,
        repo=repo.repo,
        branch=branch,
    )

    vuls, pkgs = parse_trivy_json(trivy_json, branch=branch, commit_hash=commit_hash)
    log_event(
        logging.DEBUG,
        event="trivy_json_parsed",
        phase="parse",
        owner=repo.owner,
        repo=repo.repo,
        branch=branch,
        package_count=len(pkgs),
        vulnerability_count=len(vuls),
    )
    return vuls, pkgs


def _checkout_branch(repo: GHRepository, branch: str) -> None:
    work_dir = repo.work_dir
    started_at = time.monotonic()
    log_event(
        logging.DEBUG,
        event="checkout_started",
        phase="checkout",
        owner=repo.owner,
        repo=repo.repo,
        branch=branch,
        work_dir=str(work_dir.resolve()),
    )
    try:
        subprocess.run(
            ["git", "-C", str(work_dir), "checkout", branch],
            check=True,
            capture_output=True,
            env=_git_env(),
            text=True,
            timeout=120,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        log_event(
            logging.ERROR,
            event="checkout_failed",
            phase="checkout",
            owner=repo.owner,
            repo=repo.repo,
            branch=branch,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            reason=str(exc),
            stderr_tail=_stderr_tail_from_exception(exc),
            work_dir=str(work_dir.resolve()),
        )
        raise
    log_event(
        logging.DEBUG,
        event="checkout_succeeded",
        phase="checkout",
        owner=repo.owner,
        repo=repo.repo,
        branch=branch,
        duration_ms=int((time.monotonic() - started_at) * 1000),
        work_dir=str(work_dir.resolve()),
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


def _log_branch_selection(repo: GHRepository, selection: _BranchSelectionResult) -> None:
    log_event(
        logging.INFO,
        event="branch_selection_summary",
        phase="branch_selection",
        owner=repo.owner,
        repo=repo.repo,
        activity_filter_enabled=repo.branch_activity is not None,
        default_branch=selection.default_branch or "-",
        remote_branch_count=selection.remote_branch_count,
        scan_default_branch=repo.scan_default_branch,
        selected_branch_count=len(selection.selected_branches),
        skipped_activity_count=selection.skipped_activity_count,
        skipped_name_count=selection.skipped_name_count,
    )


def _stderr_tail_from_exception(exc: subprocess.CalledProcessError | subprocess.TimeoutExpired) -> list[str]:
    stderr = getattr(exc, "stderr", None)
    if not isinstance(stderr, str) or not stderr:
        return []
    return sanitize_lines(tail_lines(stderr, limit=20))


def _git_env() -> dict[str, str]:
    env = dict(**os.environ)
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    return env
