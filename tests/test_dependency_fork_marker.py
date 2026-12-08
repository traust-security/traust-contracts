"""A filed advisory finding's dependency says when it is forked or vendored code: the
structured `fork` marker, not an imported package. The same advisory on a fork of a package
and on an imported copy of it in one repository are two findings, because the fixes differ
(a patch to the fork, a version bump of the import)."""

from __future__ import annotations

import copy
import json

import pytest
from pydantic import ValidationError
from storage_samples import sample
from test_classifier_compatibility import _definition_validator, _finding
from test_contracts import SCHEMA_DIR, _canonical_write_validator
from test_vuln_findings_advisory_fields import _errors as scan_errors

from traust_contracts.v1.models.adapter import AdapterResult
from traust_contracts.v1.models.finding import DependencyProvenance, Finding
from traust_contracts.v1.models.scan_result import ScanResult

# A fictional repository that forks `example-lib` (the fork lags the upstream fix).
FORKED = {
    "advisory": "CVE-2026-0101",
    "module": "example-lib",
    "ecosystem": "npm",
    "fork": True,
    "installed_version": "1.2.0",
    "vulnerable_range": "<1.4.0",
    "fixed_version": "1.4.0",
}
# The same repository's imported copy of `example-lib`, the same advisory.
IMPORTED = {
    "advisory": "CVE-2026-0101",
    "module": "example-lib",
    "ecosystem": "npm",
    "purl": "pkg:npm/example-lib@1.3.0",
    "installed_version": "1.3.0",
}

REPORT_FINDING = _definition_validator("report", "/$defs/finding")


def _scan_document(dependency: dict) -> dict:
    document = json.loads(sample("vuln-findings")[0])
    document["findings"][0]["dependency"] = copy.deepcopy(dependency)
    return document


def test_the_marker_is_a_boolean_on_the_dependency_block() -> None:
    fork = json.loads((SCHEMA_DIR / "report.schema.json").read_text())["$defs"]["finding"][
        "properties"
    ]["dependency"]["properties"]["fork"]
    assert fork["type"] == "boolean"


@pytest.mark.parametrize("value", [True, False])
def test_a_report_finding_states_whether_its_dependency_is_a_fork(value: bool) -> None:
    finding = {**_finding(), "dependency": {**FORKED, "fork": value}}
    REPORT_FINDING.validate(finding)
    restored = Finding.from_dict(finding).to_dict()
    assert restored["dependency"]["fork"] is value
    REPORT_FINDING.validate(restored)


@pytest.mark.parametrize("bad", ["true", 1, None, "forked"])
def test_the_marker_is_never_a_word_a_number_or_null(bad: object) -> None:
    assert not REPORT_FINDING.is_valid({**_finding(), "dependency": {**FORKED, "fork": bad}})


@pytest.mark.parametrize("bad", ["true", 1])
def test_the_model_refuses_a_coerced_marker(bad: object) -> None:
    with pytest.raises(ValidationError):
        DependencyProvenance.model_validate({**FORKED, "fork": bad})
    model = DependencyProvenance.model_validate(FORKED)
    with pytest.raises(ValidationError):
        model.fork = bad  # type: ignore[assignment]


def test_an_explicit_null_marker_reaches_the_final_schema_gate() -> None:
    model = DependencyProvenance.model_validate({**FORKED, "fork": None})
    assert model.to_dict()["fork"] is None
    assert not REPORT_FINDING.is_valid({**_finding(), "dependency": model.to_dict()})


def test_an_absent_marker_stays_absent() -> None:
    assert "fork" not in DependencyProvenance.model_validate(IMPORTED).to_dict()


def test_the_fork_and_the_import_of_one_package_are_two_report_findings() -> None:
    document = json.loads(sample("report")[0])
    fork = {**_finding(), "id": "EXAMPLE-FORK-001", "dependency": FORKED}
    imported = {**_finding(), "id": "EXAMPLE-IMPORT-001", "dependency": IMPORTED}
    document["findings"] = [fork, imported]
    _canonical_write_validator("report").validate(document)
    dependencies = [f["dependency"] for f in document["findings"]]
    assert dependencies[0]["fork"] is True and "fork" not in dependencies[1]


def test_a_vuln_findings_finding_carries_the_marker_in_the_report_shape() -> None:
    document = _scan_document(FORKED)
    assert scan_errors(document) == []
    out = ScanResult.from_dict(document).to_dict()
    assert out["findings"][0]["dependency"] == FORKED
    document["findings"][0]["dependency"]["fork"] = "yes"
    assert scan_errors(document), "a non-boolean fork marker validated"


def test_an_adapter_finding_carries_the_marker() -> None:
    document = {
        "target": "example-repository",
        "scanned_at": "2026-12-07T00:00:00Z",
        "metadata": {"tool": "example-scanner"},
        "findings": [{**_finding(), "dependency": FORKED}],
    }
    validator = _canonical_write_validator("adapter-result", canonical=True)
    validator.validate(document)
    restored = AdapterResult.from_dict(document).to_dict()
    assert restored["findings"][0]["dependency"]["fork"] is True
    validator.validate(restored)
