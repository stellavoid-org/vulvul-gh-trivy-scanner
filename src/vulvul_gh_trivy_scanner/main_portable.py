import argparse
import json
import logging
import os
import re
import shutil
import time
from pathlib import Path

from .get_vuls import get_vuls
from .infra import dump_csv
from .logging_utils import configure_logging, log_event
from .models_repo import BranchActivityConfig, GHRepository


_BRANCH_ACTIVITY_TS_RE = re.compile(r"^\d{8}T\d{6}$")


def load_repos_from_json(path: Path) -> list[GHRepository]:
    data = json.loads(path.read_text(encoding="utf-8"))
    repos_conf = data.get("repos") if isinstance(data, dict) and "repos" in data else data
    if not isinstance(repos_conf, dict):
        raise ValueError(
            "repos config must be an object mapping owner -> [repo, ...] "
            "or owner -> {org_token_name?, repos: [...]}"
        )

    repos: list[GHRepository] = []
    for owner, value in repos_conf.items():
        org_token_name: str | None = None
        repo_entries = value
        org_all_branches = None
        org_branch_regexes = None
        org_scan_default_branch = None
        org_branch_activity = None

        if isinstance(value, dict):
            repo_entries = value.get("repos")
            org_token_name = value.get("org_token_name")
            org_all_branches = value.get("all_branches")
            org_branch_regexes = value.get("branch_regexes")
            org_scan_default_branch = value.get("scan_default_branch")
            if "branch_activity" in value:
                org_branch_activity = _parse_branch_activity_config(
                    value.get("branch_activity"),
                    f"owner '{owner}'",
                )

        if not isinstance(repo_entries, list):
            raise ValueError(f"repos for owner '{owner}' must be a list")

        org_token_loaded = False
        org_token: str | None = None

        for entry in repo_entries:
            repo_name, repo_token_name = _parse_repo_entry(entry, owner)
            all_branches, branch_regexes, scan_default_branch = _parse_branch_config(
                entry,
                owner,
                org_all_branches,
                org_branch_regexes,
                org_scan_default_branch,
            )
            branch_activity = org_branch_activity
            if isinstance(entry, dict) and "branch_activity" in entry:
                branch_activity = _parse_branch_activity_config(
                    entry.get("branch_activity"),
                    f"repo '{owner}/{repo_name}'",
                )

            token_env_name = repo_token_name or org_token_name
            token = None
            if repo_token_name:
                token = _load_token_from_env(repo_token_name)
            elif org_token_name:
                if not org_token_loaded:
                    org_token = _load_token_from_env(org_token_name)
                    org_token_loaded = True
                token = org_token

            repos.append(
                GHRepository(
                    owner=owner,
                    repo=repo_name,
                    token=token,
                    token_env_name=token_env_name,
                    all_branches=all_branches,
                    branch_regexes=branch_regexes,
                    scan_default_branch=scan_default_branch,
                    branch_activity=branch_activity,
                )
            )
    return repos


def _parse_repo_entry(entry: object, owner: str) -> tuple[str, str | None]:
    if isinstance(entry, str):
        return entry, None

    if isinstance(entry, dict):
        repo_name = entry.get("repo_name") or entry.get("repo") or entry.get("name")
        if not repo_name or not isinstance(repo_name, str):
            raise ValueError(f"repo entry for owner '{owner}' is missing repo_name")
        repo_token_name = entry.get("repo_token_name")
        if repo_token_name and not isinstance(repo_token_name, str):
            raise ValueError(f"repo_token_name for '{owner}/{repo_name}' must be a string")
        return repo_name, repo_token_name

    raise ValueError(f"repo entry for owner '{owner}' must be string or object")


def _load_token_from_env(env_name: str | None) -> str | None:
    if not env_name:
        return None
    value = os.getenv(env_name)
    if value:
        return value
    log_event(
        logging.WARNING,
        event="token_env_missing",
        phase="config",
        token_env_name=env_name,
    )
    return None


def _parse_branch_config(
    entry: object,
    owner: str,
    org_all_branches: bool | None,
    org_branch_regexes: list[str] | None,
    org_scan_default_branch: bool | None,
) -> tuple[bool, list[str] | None, bool]:
    all_branches = True if org_all_branches is None else org_all_branches
    branch_regexes = org_branch_regexes
    scan_default_branch = True if org_scan_default_branch is None else org_scan_default_branch

    if isinstance(entry, dict):
        if "all_branches" in entry:
            all_branches = entry.get("all_branches")
        if "branch_regexes" in entry:
            branch_regexes = entry.get("branch_regexes")
        if "scan_default_branch" in entry:
            scan_default_branch = entry.get("scan_default_branch")

    if not isinstance(all_branches, bool):
        raise ValueError(f"all_branches for owner '{owner}' must be boolean")
    if not isinstance(scan_default_branch, bool):
        raise ValueError(f"scan_default_branch for owner '{owner}' must be boolean")

    if not all_branches:
        if not branch_regexes or not isinstance(branch_regexes, list):
            raise ValueError(
                f"branch_regexes must be a non-empty list when all_branches is false (owner '{owner}')"
            )
        if not all(isinstance(r, str) and r for r in branch_regexes):
            raise ValueError(f"branch_regexes must be non-empty strings (owner '{owner}')")
    else:
        branch_regexes = None

    return all_branches, branch_regexes, scan_default_branch


def _parse_branch_activity_config(
    raw: object,
    context: str,
) -> BranchActivityConfig | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError(f"branch_activity for {context} must be an object or null")
    if not raw:
        raise ValueError(f"branch_activity for {context} must not be empty")

    allowed_keys = {"since", "until", "past_days"}
    unknown_keys = set(raw) - allowed_keys
    if unknown_keys:
        names = ", ".join(sorted(unknown_keys))
        raise ValueError(f"branch_activity for {context} has unknown keys: {names}")

    since = raw.get("since")
    until = raw.get("until")
    past_days = raw.get("past_days")

    if past_days is not None:
        if since is not None or until is not None:
            raise ValueError(f"branch_activity for {context} cannot combine past_days with since/until")
        if isinstance(past_days, bool) or not isinstance(past_days, int) or past_days <= 0:
            raise ValueError(f"branch_activity.past_days for {context} must be a positive integer")
        return BranchActivityConfig(past_days=past_days)

    if since is None and until is None:
        raise ValueError(f"branch_activity for {context} must contain since, until, or past_days")
    _validate_branch_activity_timestamp(since, "since", context)
    _validate_branch_activity_timestamp(until, "until", context)
    return BranchActivityConfig(since=since, until=until)


def _validate_branch_activity_timestamp(value: object, field_name: str, context: str) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not _BRANCH_ACTIVITY_TS_RE.fullmatch(value):
        raise ValueError(
            f"branch_activity.{field_name} for {context} must use YYYYMMDDTHHMMSS format"
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repos", required=True, help="Path to repos.json")
    parser.add_argument(
        "--out",
        default="",
        help="Base output directory (default: current working directory). Results are written under <out>/results",
    )
    parser.add_argument("--gh-parallelism", type=int, default=4)
    parser.add_argument("--trivy-parallelism", type=int, default=2)
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
    )
    parser.add_argument(
        "--clear-work-dir",
        action="store_true",
        help="Remove each repo work dir after processing to save disk space.",
    )
    args = parser.parse_args()
    configure_logging(args.log_level)
    started_at = time.monotonic()

    repos_conf_path = Path(args.repos)
    out_base = Path(args.out) if args.out else Path.cwd()
    results_root = out_base / "results"

    out_base.mkdir(parents=True, exist_ok=True)
    if results_root.exists():
        for child in results_root.iterdir():
            if child.is_file():
                child.unlink()
            else:
                shutil.rmtree(child)
    else:
        results_root.mkdir(parents=True, exist_ok=True)

    repos = load_repos_from_json(repos_conf_path)
    log_event(
        logging.INFO,
        event="repos_loaded",
        phase="config",
        config_path=str(repos_conf_path.resolve()),
        repo_count=len(repos),
    )
    log_event(
        logging.INFO,
        event="run_started",
        phase="run",
        clear_work_dir=args.clear_work_dir,
        gh_parallelism=args.gh_parallelism,
        log_level=args.log_level,
        repo_count=len(repos),
        trivy_parallelism=args.trivy_parallelism,
    )

    success_repos, failed_repos = get_vuls(
        repos=repos,
        gh_parallelism=args.gh_parallelism,
        trivy_parallelism=args.trivy_parallelism,
        out_root=results_root,
        clear_work_dir=args.clear_work_dir,
    )

    packages_rows = []
    for r in success_repos:
        for p in r.packages:
            packages_rows.append(
                {
                    "owner": r.owner,
                    "repo": r.repo,
                    "branch": p.branch or "",
                    "commit_hash": p.commit_hash or "",
                    "package": p.name,
                    "version": p.version,
                }
            )
    dump_csv(packages_rows, results_root / "packages.csv")
    _log_csv_written("packages", results_root / "packages.csv", len(packages_rows))

    vuls_rows = []
    for r in success_repos:
        for v in r.vulnerabilities:
            vuls_rows.append(
                {
                    "owner": r.owner,
                    "repo": r.repo,
                    "branch": v.branch or "",
                    "commit_hash": v.commit_hash or "",
                    "file_path": v.file_path,
                    "vulnerability": v.vulnerability_id,
                    "package": v.package.name if v.package else (v.pkg_name or ""),
                    "version": v.installed_version or (v.package.version if v.package else ""),
                    "fixed_version": v.fixed_version or "",
                }
            )
    dump_csv(vuls_rows, results_root / "vuls.csv")
    _log_csv_written("vuls", results_root / "vuls.csv", len(vuls_rows))
    log_event(
        logging.INFO,
        event="run_completed",
        phase="run",
        duration_ms=int((time.monotonic() - started_at) * 1000),
        failed_repo_count=len(failed_repos),
        success_repo_count=len(success_repos),
        total_package_count=len(packages_rows),
        total_vulnerability_count=len(vuls_rows),
    )


def _log_csv_written(kind: str, path: Path, row_count: int) -> None:
    log_event(
        logging.INFO,
        event="csv_written",
        phase="output",
        kind=kind,
        path=str(path.resolve()),
        row_count=row_count,
    )


if __name__ == "__main__":
    main()
