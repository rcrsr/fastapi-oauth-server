"""Unit tests for record helpers in `fastapi_oauth_server.models`."""

from datetime import UTC, datetime, timedelta

import pytest

from fastapi_oauth_server.models import RefreshTokenRecord, refresh_token_expiry

_EXPIRES_AT = datetime(2030, 1, 1, tzinfo=UTC)


def _record(absolute_expires_at: datetime | None) -> RefreshTokenRecord:
    return RefreshTokenRecord(
        token_hash="h",
        grant_id="g",
        family_id="f",
        expires_at=_EXPIRES_AT,
        absolute_expires_at=absolute_expires_at,
    )


@pytest.mark.unit
def test_refresh_token_expiry_returns_expires_at_without_absolute_limit() -> None:
    assert refresh_token_expiry(_record(None)) == _EXPIRES_AT


@pytest.mark.unit
def test_refresh_token_expiry_returns_absolute_when_earlier() -> None:
    earlier = _EXPIRES_AT - timedelta(days=1)

    assert refresh_token_expiry(_record(earlier)) == earlier


@pytest.mark.unit
def test_refresh_token_expiry_returns_expires_at_when_absolute_later() -> None:
    later = _EXPIRES_AT + timedelta(days=1)

    assert refresh_token_expiry(_record(later)) == _EXPIRES_AT
