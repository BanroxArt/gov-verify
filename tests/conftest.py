from __future__ import annotations

from pathlib import Path

import pytest

from govverify import agencies
from govverify.registry import Registry
from govverify.verify import Checker

DATA = Path(__file__).parent / "data"
EXAMPLES = Path(__file__).parents[1] / "examples"


@pytest.fixture(scope="session")
def registry() -> Registry:
    return Registry.load(DATA / "dotgov-fixture.csv")


@pytest.fixture(scope="session")
def checker(registry: Registry) -> Checker:
    return Checker(registry, agencies.load())


@pytest.fixture(scope="session")
def bare_checker() -> Checker:
    return Checker(None, agencies.load())
