"""The db tier: `make ci-db` boots a throwaway Postgres and passes its URL as TEST_DATABASE_URL;
the hooks never run it. The schema is created once per session; each test's harness empties it
(reference_store.opened)."""

import asyncio
import os

import pytest

from reference_store import create_schema


@pytest.fixture(scope="session")
def database_url() -> str:
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.fail("TEST_DATABASE_URL is unset: run the db tier with `make ci-db`")
    asyncio.run(create_schema(url))
    return url
