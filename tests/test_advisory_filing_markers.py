"""An advisory-backed finding says so (`advisory_backed`), and a filed match whose impact row
would eliminate it says why it stands (`dependency.gap`), in reports and vuln-findings alike."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from referencing import Registry, Resource
from storage_samples import sample
from test_adapter_observations import _observation
from test_classifier_compatibility import _definition_validator, _finding
from test_contracts import _canonical_write_validator
from test_schema_only_fields_round_trip import REPORT

from traust_contracts.models import AdapterResult, Report
from traust_contracts.v1.models.finding import DependencyProvenance
from traust_contracts.v1.models.report import NotAffectedEntry
from traust_contracts.v1.models.scan_result import ScanResult

SCHEMA_DIR = Path(__file__).parent.parent / "artifacts_schema" / "v1"
ARTIFACT = "0b0e6c2c-3f7e-4d0a-9d3c-7e1f2a4b5c6d"
UNDETERMINED = {
    "advisory": "CVE-2024-0001",
    "module": "golang.org/x/net",
    "ecosystem": "go",
    "installed_version": "v0.33.0",
    "classification": "version_not_in_range",
    "evidence_level": "manifest",
    "impact_artifact": ARTIFACT,
    "gap": "undetermined",
}


def _errors(document: dict, schema_name: str) -> list[str]:
    resources = {}
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        resources[doc.get("$id", path.name)] = Resource.from_contents(doc)
    schema = json.loads((SCHEMA_DIR / schema_name).read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, registry=Registry().with_resources(resources.items()))
    return [e.message for e in validator.iter_errors(document)]


def _report(**finding: Any) -> dict:
    document = copy.deepcopy(REPORT)
    document["findings"][0].update(copy.deepcopy(finding))
    return document


def _scan(**finding: Any) -> dict:
    document = json.loads(sample("vuln-findings")[0])
    document["findings"][0].update(copy.deepcopy(finding))
    return document


FAMILIES = [
    pytest.param(_report, "report.schema.json", id="report"),
    pytest.param(_scan, "vuln-findings.schema.json", id="vuln-findings"),
]


@pytest.mark.parametrize(("build", "schema"), FAMILIES)
def test_an_advisory_backed_finding_says_so(build: Any, schema: str) -> None:
    assert _errors(build(advisory_backed=True, dependency=UNDETERMINED), schema) == []
    assert _errors(build(advisory_backed=False), schema) == []
    assert _errors(build(advisory_backed="yes"), schema), "a non-boolean marker validated"


@pytest.mark.parametrize(("build", "schema"), FAMILIES)
@pytest.mark.parametrize("classification", ["version_not_in_range", "not_imported"])
def test_a_gap_stands_beside_an_eliminating_row(
    build: Any, schema: str, classification: str
) -> None:
    dependency = {**UNDETERMINED, "classification": classification}
    assert _errors(build(dependency=dependency), schema) == []


@pytest.mark.parametrize(("build", "schema"), FAMILIES)
@pytest.mark.parametrize(
    "change",
    [
        {"classification": "affected"},
        {"classification": "likely_affected"},
        {"classification": None},
        {"impact_artifact": None},
        {"impact_artifact": ""},
        {"impact_artifact": "   "},
        {"gap": "coverage_unknown"},
    ],
)
def test_a_gap_needs_an_eliminating_row_behind_it(
    build: Any, schema: str, change: dict[str, Any]
) -> None:
    dependency = {**UNDETERMINED, **change}
    dependency = {k: v for k, v in dependency.items() if v is not None}
    assert _errors(build(dependency=dependency), schema), dependency


@pytest.mark.parametrize("schema", ["report.schema.json", "vuln-findings.schema.json"])
def test_an_undetermined_match_is_never_not_affected(schema: str) -> None:
    entry = {"dependency": UNDETERMINED, "rationale": "Out of range by the analysis."}
    document = _report() if schema == "report.schema.json" else _scan()
    document["not_affected"] = [entry]
    assert _errors(document, schema), "a not_affected entry carrying a gap validated"


def test_the_report_model_keeps_both_markers() -> None:
    document = _report(advisory_backed=True, dependency=UNDETERMINED)
    out = Report.from_dict(document).to_dict()
    assert out["findings"][0]["advisory_backed"] is True
    assert out["findings"][0]["dependency"] == UNDETERMINED


def test_the_scan_model_keeps_both_markers() -> None:
    out = ScanResult.from_dict(_scan(advisory_backed=True, dependency=UNDETERMINED)).to_dict()
    assert out["findings"][0]["advisory_backed"] is True
    assert out["findings"][0]["dependency"] == UNDETERMINED


@pytest.mark.parametrize(
    "change",
    [
        {"classification": "affected"},
        {"impact_artifact": None},
        {"impact_artifact": "   "},
        {"gap": "coverage_unknown"},
    ],
)
def test_the_model_refuses_a_gap_without_an_eliminating_row(change: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        DependencyProvenance.model_validate({**UNDETERMINED, **change})


def test_the_model_refuses_an_undetermined_not_affected_entry() -> None:
    document = _report()
    document["not_affected"] = [{"dependency": UNDETERMINED, "rationale": "Out of range."}]
    with pytest.raises(ValidationError):
        Report.from_dict(document)


def test_findings_without_the_markers_stay_valid() -> None:
    assert _errors(_report(), "report.schema.json") == []
    assert _errors(_scan(), "vuln-findings.schema.json") == []


def test_the_scan_model_keeps_an_explicit_null_marker_for_the_schema_to_refuse() -> None:
    document = _scan(advisory_backed=None)
    out = ScanResult.from_dict(document).to_dict()
    assert out["findings"][0]["advisory_backed"] is None
    assert _errors(out, "vuln-findings.schema.json"), "a null marker validated"


def test_a_rejected_edit_leaves_a_gapped_dependency_unchanged() -> None:
    dependency = DependencyProvenance.model_validate(UNDETERMINED)
    with pytest.raises(ValidationError):
        dependency.classification = "affected"
    with pytest.raises(ValidationError):
        dependency.impact_artifact = None
    assert dependency.model_dump(mode="json", exclude_none=True) == UNDETERMINED


def test_a_rejected_edit_leaves_a_not_affected_entry_unchanged() -> None:
    eliminated = {**UNDETERMINED}
    del eliminated["gap"]
    entry = NotAffectedEntry.model_validate({"dependency": eliminated, "rationale": "Out."})
    with pytest.raises(ValidationError):
        entry.dependency = DependencyProvenance.model_validate(UNDETERMINED)
    assert entry.to_dict() == {"dependency": eliminated, "rationale": "Out."}


def _adapter(**finding: Any) -> dict:
    observation = {**_observation(), **copy.deepcopy(finding)}
    return {
        "target": "example-repository",
        "scanned_at": "2026-10-23T00:00:00Z",
        "metadata": {"tool": "osv-scanner", "scanner_version": "2.0.0"},
        "findings": [observation],
    }


def _canonical(**finding: Any) -> tuple[dict, Draft202012Validator]:
    return _report(**finding), _canonical_write_validator("report", canonical=True)


ALL_FAMILIES = [
    *FAMILIES,
    pytest.param(_adapter, "adapter-result.schema.json", id="adapter-result"),
]


@pytest.mark.parametrize(("build", "schema"), ALL_FAMILIES)
def test_an_advisory_backed_finding_with_its_dependency_validates(build: Any, schema: str) -> None:
    assert _errors(build(advisory_backed=True, dependency=UNDETERMINED), schema) == []


@pytest.mark.parametrize(("build", "schema"), ALL_FAMILIES)
def test_an_advisory_backed_finding_without_its_dependency_is_refused(
    build: Any, schema: str
) -> None:
    # traust-core's report checks refuse it at intake; the schema refuses it first
    errors = _errors(build(advisory_backed=True), schema)
    assert any("'dependency' is a required property" in e for e in errors), errors


@pytest.mark.parametrize(("build", "schema"), ALL_FAMILIES)
@pytest.mark.parametrize("marker", [False, "absent"])
def test_a_finding_not_marked_advisory_backed_needs_no_dependency(
    build: Any, schema: str, marker: bool | str
) -> None:
    document = build() if marker == "absent" else build(advisory_backed=marker)
    assert _errors(document, schema) == []
    assert _errors(build(advisory_backed=False, dependency=UNDETERMINED), schema) == []


def test_the_canonical_write_refuses_an_advisory_backed_finding_without_its_dependency() -> None:
    document, validator = _canonical(advisory_backed=True)
    assert not validator.is_valid(document)
    document, validator = _canonical(advisory_backed=True, dependency=UNDETERMINED)
    assert validator.is_valid(document), [e.message for e in validator.iter_errors(document)]


def test_a_validation_novel_finding_refuses_an_advisory_backed_one_without_its_dependency() -> None:
    validator = _definition_validator("validation", "/$defs/novel_finding")
    finding = {**_finding(), "advisory_backed": True}
    assert not validator.is_valid(finding)
    assert validator.is_valid({**finding, "dependency": UNDETERMINED})


@pytest.mark.parametrize(
    ("model", "build"),
    [
        pytest.param(Report, _report, id="report"),
        pytest.param(ScanResult, _scan, id="vuln-findings"),
        pytest.param(AdapterResult, _adapter, id="adapter-result"),
    ],
)
def test_the_models_refuse_an_advisory_backed_finding_without_its_dependency(
    model: Any, build: Any
) -> None:
    with pytest.raises(ValidationError, match="advisory-backed"):
        model.from_dict(build(advisory_backed=True))
    with pytest.raises(ValidationError, match="advisory-backed"):
        model.from_dict(build(advisory_backed=True, dependency=None))
    out = model.from_dict(build(advisory_backed=True, dependency=UNDETERMINED)).to_dict()
    assert out["findings"][0]["dependency"] == UNDETERMINED
    for document in (build(), build(advisory_backed=False), build(advisory_backed=None)):
        assert "dependency" not in model.from_dict(document).to_dict()["findings"][0]


@pytest.mark.parametrize(
    ("model", "build"),
    [
        pytest.param(Report, _report, id="report"),
        pytest.param(ScanResult, _scan, id="vuln-findings"),
    ],
)
def test_a_rejected_edit_leaves_an_advisory_backed_finding_unchanged(
    model: Any, build: Any
) -> None:
    backed = model.from_dict(build(advisory_backed=True, dependency=UNDETERMINED)).findings[0]
    with pytest.raises(ValidationError, match="advisory-backed"):
        backed.dependency = None
    assert backed.dependency is not None
    code = model.from_dict(build()).findings[0]
    with pytest.raises(ValidationError, match="advisory-backed"):
        code.advisory_backed = True
    assert code.advisory_backed is None
