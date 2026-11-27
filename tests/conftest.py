import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from rlz.catalog import load_catalog  # noqa: E402


@pytest.fixture(scope="session")
def root():
    return ROOT


@pytest.fixture(scope="session")
def catalog():
    return load_catalog(ROOT / "controls" / "catalog.yaml")


def make(rtype, values, name="x", module="module.t"):
    from rlz.plan import Resource
    return Resource(f"{module}.{rtype}.{name}", rtype, name, values)


TAGS = {"data-classification": "confidential", "compliance-scope": "shared", "owner": "t"}
PCI = {"data-classification": "restricted-pci", "compliance-scope": "pci-cde", "owner": "payments"}
