from rlz.catalog import Control, validate, FRAMEWORKS
from rlz.checks import CHECKS


def test_catalog_loads_and_is_valid(catalog):
    assert len(catalog.controls) >= 20


def test_every_check_is_bound_to_a_control(catalog):
    bound = {k for c in catalog.controls for k in c.checks}
    assert set(CHECKS) == bound, f"unbound: {set(CHECKS) - bound}, phantom: {bound - set(CHECKS)}"


def test_every_framework_has_coverage(catalog):
    for fw in FRAMEWORKS:
        assert len(catalog.clause_index(fw)) >= 15


def test_validate_catches_bad_controls():
    bad = [Control(id="X", title="t", layer="magic", implemented_by=[]),
           Control(id="X", title="t", layer="preventive", pci=["1.1"], implemented_by=["a"], checks=["C"]),
           Control(id="Y", title="t", layer="preventive", pci=["1.1"], implemented_by=["a"], checks=["C"])]
    errs = " ".join(validate(bad))
    for frag in ["duplicate control id X", "invalid layer", "maps to no framework", "no implementation", "bound to both"]:
        assert frag in errs


def test_clause_index_sorted_numerically(catalog):
    keys = list(catalog.clause_index("pci"))
    assert keys.index("1.2.1") < keys.index("10.2.1") < keys.index("12.5.1")
