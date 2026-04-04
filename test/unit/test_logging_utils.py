import io
import logging
import sys

from vulvul_gh_trivy_scanner.logging_utils import (
    configure_logging,
    get_logger,
    log_event,
    sanitize_text,
)


def test_log_event_formats_reserved_fields_and_sorted_extra_fields(monkeypatch):
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stream)

    configure_logging("INFO")
    log_event(
        logging.INFO,
        event="sample",
        phase="scan",
        owner="alice",
        repo="demo",
        branch="main",
        zulu=1,
        alpha="x",
    )

    assert (
        stream.getvalue().strip()
        == 'INFO event="sample" owner="alice" repo="demo" branch="main" phase="scan" alpha="x" zulu=1'
    )


def test_log_event_serializes_json_literals_and_escapes_newlines(monkeypatch):
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stream)

    configure_logging("INFO")
    log_event(
        logging.INFO,
        event="values",
        phase="scan",
        owner=None,
        repo=None,
        branch=None,
        enabled=True,
        items=["a", "b"],
        line="hello\nworld",
    )

    line = stream.getvalue().strip()
    assert 'owner="-" repo="-" branch="-" phase="scan"' in line
    assert 'enabled=true' in line
    assert 'items=["a", "b"]' in line
    assert 'line="hello\\nworld"' in line


def test_sanitize_text_redacts_token_in_https_url():
    text = "fatal: https://ghp_secret@github.com/org/repo.git"
    sanitized = sanitize_text(text)

    assert sanitized == "fatal: https://***@github.com/org/repo.git"
    assert "ghp_secret" not in sanitized


def test_configure_logging_is_idempotent_and_does_not_duplicate_handlers(monkeypatch):
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stream)

    logger = configure_logging("INFO")
    logger = configure_logging("DEBUG")

    log_event(logging.INFO, event="once", phase="run")

    lines = [line for line in stream.getvalue().splitlines() if line.strip()]
    assert len(lines) == 1
    assert 'event="once"' in lines[0]
    assert logger.name == "vulvul_gh_trivy_scanner"
    assert logger.propagate is False
    assert len(get_logger().handlers) == 1
