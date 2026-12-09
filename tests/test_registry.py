from __future__ import annotations

import pytest

from govverify.registry import Registry

HEAD = "Domain name,Domain type,Organization name,Suborganization name,City,State,Security contact email\n"


def test_loads_fixture(registry: Registry) -> None:
    rec = registry.get("ftc.gov")
    assert rec is not None
    assert rec.org == "Federal Trade Commission"
    assert rec.federal
    assert "examplecounty.gov" in registry
    assert not registry.federal_only


def test_security_contact_column_is_never_kept() -> None:
    r = Registry.parse(HEAD + "agency.gov,Federal - Executive,Agency,,City,ZZ,someone@agency.example\n")
    rec = r.get("agency.gov")
    assert rec is not None
    assert "someone" not in repr(rec)
    assert "someone" not in str(rec.to_json())


def test_missing_columns() -> None:
    with pytest.raises(ValueError, match="not a dotgov CSV"):
        Registry.parse("domain,owner\nftc.gov,FTC\n", "bad.csv")


def test_skips_non_gov_rows_and_normalises() -> None:
    r = Registry.parse(HEAD + "FTC.GOV.,Federal - Executive,X,,,,\nexample.com,City,Y,,,,\n")
    assert "ftc.gov" in r
    assert len(r) == 1
    assert r.federal_only


def test_merge() -> None:
    a = Registry.parse(HEAD + "a.gov,Federal - Executive,A,,,,\n", "fed.csv")
    b = Registry.parse(HEAD + "b.gov,City,B,,,,\n", "full.csv")
    m = Registry.merge([a, b])
    assert len(m) == 2
    assert m.labels == ["fed.csv", "full.csv"]


def test_bom(tmp_path: object) -> None:
    import pathlib

    p = pathlib.Path(str(tmp_path)) / "bom.csv"
    p.write_text("\ufeff" + HEAD + "a.gov,Federal,A,,,,\n", encoding="utf-8")
    assert "a.gov" in Registry.load(p)
