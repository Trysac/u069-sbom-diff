"""Tests for the standalone script shipped with the agent skill (skill/sbom-diff)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

from sbom_diff import diff, load_sbom, render

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skill" / "sbom-diff" / "scripts" / "sbom_diff.py"
FIXTURES = Path(__file__).parent / "fixtures"
BASE = FIXTURES / "base.json"
HEAD = FIXTURES / "head.json"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("skill_sbom_diff", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_script_report_matches_package(fmt: str, capsys: pytest.CaptureFixture[str]) -> None:
    code = _load_script().main([str(BASE), str(HEAD), "--format", fmt])
    assert code == 0
    expected = render(diff(load_sbom(BASE), load_sbom(HEAD)), "text" if fmt == "text" else "json")
    assert capsys.readouterr().out.rstrip("\n") == expected


def test_script_json_matches_expected_fixture(capsys: pytest.CaptureFixture[str]) -> None:
    _load_script().main([str(BASE), str(HEAD), "--format", "json"])
    expected = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
    assert json.loads(capsys.readouterr().out) == expected


def test_script_fail_on_exit_codes() -> None:
    script = _load_script()
    assert script.main([str(BASE), str(HEAD), "--fail-on", "added,downgrade"]) == 1
    assert script.main([str(BASE), str(BASE), "--fail-on", "added"]) == 0


def test_script_invalid_input_exit_code(tmp_path: Path) -> None:
    script = _load_script()
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert script.main([str(bad), str(HEAD)]) == 2
    assert script.main([str(BASE), str(tmp_path / "missing.json")]) == 2
    assert script.main([str(BASE), str(HEAD), "--fail-on", "nope"]) == 2
