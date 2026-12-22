"""The conformance suite against the reference store: what a consumer's tests/db does with its
own store."""

import pytest

from mcp_core.testing.conformance import StoreConformance
from mcp_core.testing.harness import HarnessFactory

from reference_store import opened


class TestReferenceStore(StoreConformance):
    @pytest.fixture
    def harness(self, database_url: str) -> HarnessFactory[int, int]:
        return lambda: opened(database_url)
