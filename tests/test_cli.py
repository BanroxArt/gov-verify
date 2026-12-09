from __future__ import annotations

import json

import pytest

from govverify.__main__ import main

from .conftest import DATA, EXAMPLES

FIX = str(DATA / "dotgov-fixture.csv")


def test_check_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "--dotgov", FIX, "--url", "https://reportfraud.ftc.gov/"]) == 0
    assert main(["check", "--dotgov", FIX, "--url", "https://new.examplecity-unlisted.gov/"]) == 3
    assert main(["check", "--dotgov", FIX, "--url", "https://ftc.gov.refunds.example.com/"]) == 2
    out = capsys.readouterr().out
    assert "IMPOSTOR_LIKELY" in out
    assert "Read to the customer:" in out


def test_check_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(
        [
            "check",
            "--dotgov",
            FIX,
            "--json",
            "--page",
            str(EXAMPLES / "pages" / "reportfraud-clone.html"),
            "--page-url",
            "https://reportfraud-ftc.example/",
        ]
    )
    assert rc == 2
    j = json.loads(capsys.readouterr().out)
    assert j["page"]["asks_for"] == ["drivers_license", "passport", "ssn"]


def test_text_file_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO("The IRS agent wants Target gift cards."))
    assert main(["check", "--text-file", "-", "--no-quotes"]) == 2
    assert "GV-SCRIPT-GIFTCARD" in capsys.readouterr().out


def test_batch(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["batch", "--dotgov", FIX, str(EXAMPLES / "cases.jsonl")]) == 2
    cap = capsys.readouterr()
    lines = [json.loads(x) for x in cap.out.splitlines()]
    assert len(lines) == 12
    assert json.loads(cap.err)["summary"]["consistent"] == 2


def test_batch_bad_line(tmp_path: object, capsys: pytest.CaptureFixture[str]) -> None:
    import pathlib

    p = pathlib.Path(str(tmp_path)) / "c.jsonl"
    p.write_text('{"id": "a"}\n{not json\n', encoding="utf-8")
    assert main(["batch", str(p)]) == 1
    assert "c.jsonl:2" in capsys.readouterr().err


def test_host(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["host", "https://reportfraud.ftc.gov@collect.example.invalid/"]) == 0
    j = json.loads(capsys.readouterr().out)
    assert j["host"] == "collect.example.invalid"


def test_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    j = json.loads(capsys.readouterr().out)
    assert any(r.get("rule") == "GV-SCRIPT-PROTECT" for r in j)


def test_missing_file(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "--dotgov", "nope.csv", "--url", "ftc.gov"]) == 1
