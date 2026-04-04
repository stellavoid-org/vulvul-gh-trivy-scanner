import json
import logging
import re
import sys
from pathlib import Path


LOGGER_NAME = "vulvul_gh_trivy_scanner"
RESERVED_FIELDS = ("event", "owner", "repo", "branch", "phase")
_HTTPS_USERINFO_RE = re.compile(r"(https://)([^/\s@]+)@")


def configure_logging(level_name: str) -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(_coerce_level(level_name))
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    logger.addHandler(handler)
    return logger


def get_logger() -> logging.Logger:
    return logging.getLogger(LOGGER_NAME)


def log_event(
    level: int,
    *,
    event: str,
    phase: str,
    owner: str | None = "-",
    repo: str | None = "-",
    branch: str | None = "-",
    **fields: object,
) -> None:
    parts = [
        f'event={_serialize_value(event)}',
        f'owner={_serialize_value(_normalize_context(owner))}',
        f'repo={_serialize_value(_normalize_context(repo))}',
        f'branch={_serialize_value(_normalize_context(branch))}',
        f'phase={_serialize_value(phase)}',
    ]
    for key in sorted(fields):
        parts.append(f"{key}={_serialize_value(fields[key])}")
    get_logger().log(level, " ".join(parts))


def sanitize_text(text: str) -> str:
    return _HTTPS_USERINFO_RE.sub(r"\1***@", text)


def sanitize_lines(lines: list[str]) -> list[str]:
    return [sanitize_text(line.rstrip("\n")) for line in lines]


def _normalize_context(value: str | None) -> str:
    if value in (None, ""):
        return "-"
    return value


def _serialize_value(value: object) -> str:
    if isinstance(value, Path):
        value = str(value)
    return json.dumps(value, ensure_ascii=False)


def _coerce_level(level_name: str) -> int:
    level = getattr(logging, level_name, None)
    if not isinstance(level, int):
        raise ValueError(f"invalid log level: {level_name}")
    return level
