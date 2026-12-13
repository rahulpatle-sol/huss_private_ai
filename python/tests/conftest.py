import pao_core
import pytest


@pytest.fixture
def core(tmp_path):
    return pao_core.Core.open(str(tmp_path), "correct horse battery staple")


@pytest.fixture
def grant_for(core):
    """Owner approves a grant: stands in for the UI click."""

    def make(scopes, ttl_s=600):
        pending = core.request_grant("app:demo", scopes, "test", ttl_s)
        return core.approve(pending)

    return make
