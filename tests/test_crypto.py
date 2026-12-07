import pytest

from fastapi_oauth_server.crypto import tls_context


@pytest.mark.unit
def test_tls_context_is_built_once_and_shared() -> None:
    assert tls_context() is tls_context()
