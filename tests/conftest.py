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
    """tests/fixtures/test_corpus.db, rebuilt once per test session."""
    return make_fixture_db.build(make_fixture_db.DEFAULT_PATH)


@pytest.fixture
def db(fixture_db_path, tmp_path):
    """A private copy of the fixture database that a test may change."""
    dst = tmp_path / "test_corpus.db"
    shutil.copyfile(fixture_db_path, dst)
    return dst
