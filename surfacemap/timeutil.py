"""UTC time parsing and formatting."""

from __future__ import annotations

from datetime import datetime, timezone

UTC = timezone.utc


def parse_time(text: str | None) -> datetime | None:
    """Parse ISO 8601 text as UTC. Text without a zone is taken as UTC.

    Returns None for missing or unparseable text instead of raising, because
    the input comes from outside (crt.sh) and one bad date shouldn't stop a scan.
    """
    if not text:
        return None
    text = text.strip().replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def fmt_time(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
