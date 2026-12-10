import os
import shutil
import sys

import pytest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(TESTS_DIR)
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, TESTS_DIR)

import make_fixture_db  # noqa: E402


@pytest.fixture(scope="session")
def fixture_db_path():
    """tests/fixtures/test_corpus.db (every fixture row), rebuilt once per test session."""
    return make_fixture_db.build(make_fixture_db.DEFAULT_PATH)


@pytest.fixture(scope="session")
def base_db_path(tmp_path_factory):
    """The fixture database without the known-outcome programs (make_fixture_db.PROGRAMS)."""
    return make_fixture_db.build(str(tmp_path_factory.mktemp("fixture") / "base_corpus.db"), programs=False)


@pytest.fixture
def db(base_db_path, tmp_path):
    """A private copy of the base fixture database that a unit test may change."""
    dst = tmp_path / "test_corpus.db"
    shutil.copyfile(base_db_path, dst)
    return dst


@pytest.fixture
def full_db(fixture_db_path, tmp_path):
    """A private copy of tests/fixtures/test_corpus.db (every fixture row)."""
    dst = tmp_path / "test_corpus.db"
    shutil.copyfile(fixture_db_path, dst)
    return dst


@pytest.fixture
def no_network(monkeypatch):
    """For the LLM review tests (pytestmark usefixtures): no request may reach the network; every
    requests call or non-local connection fails loudly unless the test replaced the HTTP layer it
    uses (run_llm_review.http_post / http_get). Not autouse: the real-tool tests (e.g. the static C
    image test, which downloads Semgrep rules) reach the network on purpose."""
    import socket
    real_connect = socket.socket.connect

    def connect(self, address):
        if isinstance(address, tuple) and address and address[0] not in ("127.0.0.1", "localhost", "::1"):
            raise AssertionError(f"test tried a network connection to {address}")
        return real_connect(self, address)
    monkeypatch.setattr(socket.socket, "connect", connect)
    try:
        import requests.sessions
    except ImportError:
        return

    def refuse(self, method, url, *a, **k):
        raise AssertionError(f"test tried a real HTTP request: {method} {url}")
    monkeypatch.setattr(requests.sessions.Session, "request", refuse)
