from vulvul_gh_trivy_scanner.models_repo import BranchActivityConfig, GHRepository


def test_mark_accessible_and_inaccessible():
    repo = GHRepository(owner="alice", repo="sample")

    repo.mark_accessible()
    assert repo.is_accessible is True
    assert repo.access_error is None

    repo.mark_inaccessible("no access")
    assert repo.is_accessible is False
    assert repo.access_error == "no access"


def test_repository_stores_branch_activity_config():
    activity = BranchActivityConfig(
        since="20260401T000000",
        until="20260407T235959",
    )
    repo = GHRepository(owner="alice", repo="sample", branch_activity=activity)

    assert repo.branch_activity == activity
    assert repo.branch_activity is not None
    assert repo.branch_activity.since == "20260401T000000"
    assert repo.branch_activity.until == "20260407T235959"
    assert repo.branch_activity.past_days is None
