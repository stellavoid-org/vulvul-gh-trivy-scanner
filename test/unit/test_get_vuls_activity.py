from datetime import datetime, timedelta, timezone

from vulvul_gh_trivy_scanner.get_vuls import (
    _BranchActivityWindow,
    _is_commit_in_window,
    _parse_branch_activity_timestamp,
    _resolve_branch_activity_window,
)
from vulvul_gh_trivy_scanner.models_repo import BranchActivityConfig


def test_resolve_branch_activity_window_uses_fixed_reference_now_for_past_days():
    jst = timezone(timedelta(hours=9))
    reference_now = datetime(2026, 4, 4, 12, 0, 0, tzinfo=jst)

    window = _resolve_branch_activity_window(
        BranchActivityConfig(past_days=14),
        reference_now,
    )

    assert window is not None
    assert window.since_ts == int((reference_now - timedelta(days=14)).timestamp())
    assert window.until_ts == int(reference_now.timestamp())


def test_parse_branch_activity_timestamp_uses_reference_timezone():
    jst = timezone(timedelta(hours=9))
    reference_now = datetime(2026, 4, 4, 12, 0, 0, tzinfo=jst)

    ts = _parse_branch_activity_timestamp("20260401T000000", reference_now)

    assert ts == int(datetime(2026, 4, 1, 0, 0, 0, tzinfo=jst).timestamp())


def test_is_commit_in_window_is_inclusive():
    window = _BranchActivityWindow(since_ts=100, until_ts=200)

    assert _is_commit_in_window(100, window) is True
    assert _is_commit_in_window(200, window) is True
    assert _is_commit_in_window(99, window) is False
    assert _is_commit_in_window(201, window) is False
