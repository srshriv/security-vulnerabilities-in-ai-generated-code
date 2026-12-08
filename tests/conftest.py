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
